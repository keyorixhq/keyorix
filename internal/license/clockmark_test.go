package license

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// memStore is a system_metadata double with the two methods ClockMarkStore needs and
// switchable faults. It does not embed the storage interface.
type memStore struct {
	mu       sync.Mutex
	val      string
	found    bool
	readErr  error
	writeErr error
	writes   int
	// beforeCAS runs inside CompareAndSetSystemMetadata before the compare: a concurrent
	// writer (another replica) landing between the keeper's read and its write.
	beforeCAS func(s *memStore)
}

func (s *memStore) GetSystemMetadata(_ context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != ClockMarkKey {
		return "", false, fmt.Errorf("unexpected key %q", key)
	}
	if s.readErr != nil {
		return "", false, s.readErr
	}
	return s.val, s.found, nil
}

func (s *memStore) CompareAndSetSystemMetadata(_ context.Context, key, old string, oldFound bool, value string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != ClockMarkKey {
		return false, fmt.Errorf("unexpected key %q", key)
	}
	if s.beforeCAS != nil {
		f := s.beforeCAS
		s.beforeCAS = nil
		f(s)
	}
	if s.writeErr != nil {
		return false, s.writeErr
	}
	if s.found != oldFound || (oldFound && s.val != old) {
		return false, nil
	}
	s.val, s.found = value, true
	s.writes++
	return true, nil
}

func (s *memStore) stored(t *testing.T) time.Time {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.found {
		return time.Time{}
	}
	v, err := time.Parse(time.RFC3339Nano, s.val)
	if err != nil {
		t.Fatalf("stored mark %q is not a time: %v", s.val, err)
	}
	return v
}

func (s *memStore) set(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.val, s.found = t.UTC().Format(time.RFC3339Nano), true
}

// observeEvery is the observation step of these tests: hourly. Observe does not depend on
// the cadence; the server's (ClockMarkInterval) is shorter and only records more often.
const observeEvery = time.Hour

// fakeHost is one server process: a wall clock that tests set (and set back) and a
// monotonic clock that only moves forward with advance.
type fakeHost struct {
	wall time.Time
	mono time.Duration
	logs []string
}

func (h *fakeHost) advance(d time.Duration) { h.wall = h.wall.Add(d); h.mono += d }

func (h *fakeHost) keeper(store ClockMarkStore) *ClockMark {
	return newClockMark(store, func() time.Time { return h.wall }, func() time.Duration { return h.mono },
		func(f string, a ...any) { h.logs = append(h.logs, fmt.Sprintf(f, a...)) })
}

var t0 = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

// testLicence is a validly signed, in-date-at-t0 licence that expires at t0+90d.
func testLicence(t *testing.T) (string, *trust.KeyRegistry) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	testKey = priv
	tok, err := licenseverify.Issue(licenseverify.License{
		Licensee: "ACME", Features: []string{licenseverify.FeatureBilling}, DeploymentID: "dep-1",
		IssuedAt: t0.Add(-275 * 24 * time.Hour), NotAfter: t0.Add(90 * 24 * time.Hour), KeyID: "k1",
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	reg := trust.NewRegistry()
	if err := reg.Add(trust.PurposeLicense, "k1", pub); err != nil {
		t.Fatal(err)
	}
	return tok, reg
}

// status is the gate's verdict on host h with keeper k's in-memory mark (what the server's
// gate computes through SetClockMark).
func status(h *fakeHost, k *ClockMark) licenseverify.State {
	return licenseverify.EvaluateWithClockMark(testTok, testReg, "dep-1", h.wall, 14*24*time.Hour, k.Mark()).State
}

// rollback is the gate's verdict, with keeper k's in-memory mark, on a licence that expires
// exactly at host h's clock reading (no grace): the licence a clock set back to that reading
// would revive. Since decision N1 (b) a clock more than a day behind the mark no longer
// makes every licence invalid; the licence is judged at the mark less a day, so this one is
// expired exactly when the mark has caught the set-back clock, and granting otherwise.
func rollback(t *testing.T, h *fakeHost, k *ClockMark) licenseverify.State {
	t.Helper()
	tok, err := licenseverify.Issue(licenseverify.License{
		Licensee: "ACME", Features: []string{licenseverify.FeatureBilling}, DeploymentID: "dep-1",
		IssuedAt: h.wall.Add(-275 * 24 * time.Hour), NotAfter: h.wall, KeyID: "k1",
	}, testKey)
	if err != nil {
		t.Fatal(err)
	}
	return licenseverify.EvaluateWithClockMark(tok, testReg, "dep-1", h.wall, 0, k.Mark()).State
}

// seeded is a store whose first mark (at) is already recorded: an install past its first
// ClockMarkStartConfirm of running.
func seeded(at time.Time) *memStore {
	s := &memStore{}
	s.set(at)
	return s
}

var (
	testTok string
	testReg *trust.KeyRegistry
	testKey ed25519.PrivateKey
)

func setupLicence(t *testing.T) {
	t.Helper()
	testTok, testReg = testLicence(t)
}

func observe(t *testing.T, k *ClockMark) {
	t.Helper()
	if err := k.Observe(context.Background()); err != nil {
		t.Fatalf("Observe: %v", err)
	}
}

// TestClockMark_ClockSetBackAfterRecordedMarkDegrades is #5820's acceptance: the server runs
// past the licence's expiry and grace, recording the mark; the host clock is set back into
// the validity window and the server restarted. The licence stays expired instead of
// reviving: it is judged at the mark (N1 (b)), with the database untouched.
func TestClockMark_ClockSetBackAfterRecordedMarkDegrades(t *testing.T) {
	setupLicence(t)
	store := seeded(t0)
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	observe(t, k)
	for range 24 * 110 { // 110 days of hourly records: past not_after (t0+90d) and the 14-day grace
		h.advance(observeEvery)
		observe(t, k)
	}
	if got := status(h, k); got != licenseverify.StateExpired {
		t.Fatalf("premise: after expiry and grace the licence is expired, got %s", got)
	}
	if got := store.stored(t); !got.Equal(h.wall) {
		t.Fatalf("stored mark %s, want the last hourly record %s", got, h.wall)
	}

	// Set the clock back to inside the validity window and restart (a new process).
	h2 := &fakeHost{wall: t0.Add(5 * 24 * time.Hour)}
	k2 := h2.keeper(store)
	observe(t, k2)
	if st := licenseverify.EvaluateWithClockMark(testTok, testReg, "dep-1", h2.wall, 14*24*time.Hour, time.Time{}); !st.Grants() {
		t.Fatalf("premise: without the mark the set-back clock revives the licence, got %s", st.State)
	}
	if got := status(h2, k2); got != licenseverify.StateExpired {
		t.Fatalf("clock set back after a recorded mark: state %s, want expired (judged at the mark)", got)
	}
	if logs := strings.Join(h2.logs, "\n"); !strings.Contains(logs, "WARNING: License clock mark") || !strings.Contains(logs, fmtMark(h2.wall)) {
		t.Fatalf("a clock behind the mark must be logged as a WARNING naming it, got %q", h2.logs)
	}
	if !store.stored(t).Equal(h.wall) {
		t.Fatalf("a set-back clock must not lower the stored mark: %s", store.stored(t))
	}
}

// TestClockMark_SkewWithinADayDoesNotDegrade: a host whose clock is up to a day behind the
// recorded mark (another replica ahead, a restart after a small correction) is judged at its
// own clock with no WARNING; at 25 hours the licence is judged at the mark less a day: an
// in-date one keeps granting with a WARNING, and one that expires at the host clock is
// expired.
func TestClockMark_SkewWithinADayDoesNotDegrade(t *testing.T) {
	setupLicence(t)
	store := &memStore{}
	store.set(t0)
	for _, behind := range []time.Duration{0, time.Hour, 23 * time.Hour, 24 * time.Hour} {
		h := &fakeHost{wall: t0.Add(-behind)}
		k := h.keeper(store)
		observe(t, k)
		if got := status(h, k); got != licenseverify.StateActive {
			t.Fatalf("clock %s behind the mark: state %s, want active", behind, got)
		}
		if got := rollback(t, h, k); got != licenseverify.StateExpiringSoon {
			t.Fatalf("clock %s behind the mark: a licence expiring at the clock is %s, want expiring_soon (judged at the clock)", behind, got)
		}
		if strings.Contains(strings.Join(h.logs, "\n"), "WARNING") {
			t.Fatalf("clock %s behind the mark: no WARNING expected, got %q", behind, h.logs)
		}
	}
	h := &fakeHost{wall: t0.Add(-25 * time.Hour)}
	k := h.keeper(store)
	observe(t, k)
	if got := status(h, k); got != licenseverify.StateActive {
		t.Fatalf("clock 25h behind the mark, licence in date: state %s, want active", got)
	}
	if got := rollback(t, h, k); got != licenseverify.StateExpired {
		t.Fatalf("clock 25h behind the mark: a licence expiring at the clock is %s, want expired", got)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "WARNING: License clock mark") {
		t.Fatalf("clock 25h behind the mark must be logged as a WARNING, got %q", h.logs)
	}
}

// TestClockMark_StartRecordsAndAdvancesOnlyForward: the first start records the host clock
// once it has run ClockMarkStartConfirm (F2), each hourly observation moves it forward, and
// a clock behind the mark never lowers it.
func TestClockMark_StartRecordsAndAdvancesOnlyForward(t *testing.T) {
	store := &memStore{}
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	if !k.Mark().IsZero() {
		t.Fatal("no mark before the first observation")
	}
	observe(t, k)
	if store.found || !k.Mark().IsZero() {
		t.Fatalf("first start: stored %v, memory %s, want nothing before %s", store.found, k.Mark(), ClockMarkStartConfirm)
	}
	h.advance(ClockMarkStartConfirm)
	observe(t, k)
	start := t0.Add(ClockMarkStartConfirm)
	if !store.stored(t).Equal(start) || !k.Mark().Equal(start) {
		t.Fatalf("first record: stored %s, memory %s, want %s", store.stored(t), k.Mark(), start)
	}
	h.advance(observeEvery)
	observe(t, k)
	if !store.stored(t).Equal(start.Add(time.Hour)) {
		t.Fatalf("hourly record: stored %s", store.stored(t))
	}
	// A small step back (NTP correction of 30 minutes) does not lower it; the mark moves on
	// by the hour that really passed.
	h.wall = h.wall.Add(-30 * time.Minute)
	h.mono += observeEvery
	observe(t, k)
	if !store.stored(t).Equal(start.Add(2 * time.Hour)) {
		t.Fatalf("a clock behind the mark must not lower it: stored %s, want %s", store.stored(t), start.Add(2*time.Hour))
	}
}

// TestClockMark_ForwardJumpNeedsADay: a clock that jumps years ahead (bad NTP, wrong BIOS
// date) is not recorded; if it is corrected within a day nothing is left behind and the
// licence keeps granting. A jump that holds for a day is recorded.
func TestClockMark_ForwardJumpNeedsADay(t *testing.T) {
	setupLicence(t)
	t.Run("running server, jump corrected within a day", func(t *testing.T) {
		store := seeded(t0)
		h := &fakeHost{wall: t0}
		k := h.keeper(store)
		observe(t, k)
		h.advance(observeEvery)
		h.wall = h.wall.Add(5 * 365 * 24 * time.Hour) // NTP jump
		for range 20 {
			observe(t, k)
			h.advance(observeEvery)
		}
		// Only the 20 hours that really passed are recorded, never the jumped clock.
		if !store.stored(t).Equal(t0.Add(20 * time.Hour)) {
			t.Fatalf("an unconfirmed jump must not be recorded: stored %s, want %s", store.stored(t), t0.Add(20*time.Hour))
		}
		h.wall = h.wall.Add(-5 * 365 * 24 * time.Hour) // corrected
		observe(t, k)
		if got := status(h, k); got != licenseverify.StateActive {
			t.Fatalf("after the correction: state %s, want active", got)
		}
		if !store.stored(t).Equal(h.wall) {
			t.Fatalf("after the correction the mark follows the clock again: stored %s, clock %s", store.stored(t), h.wall)
		}
	})
	t.Run("start with a wrong BIOS date, corrected after a restart", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		h := &fakeHost{wall: t0.Add(30 * 365 * 24 * time.Hour)}
		k := h.keeper(store)
		observe(t, k)
		const ran = ClockMarkStartConfirm - time.Minute // restarted before the step is confirmed
		h.advance(ran)
		observe(t, k)
		if !store.stored(t).Equal(t0.Add(ran)) {
			t.Fatalf("a far-future start clock must not be recorded before %s (only the elapsed %s): stored %s", ClockMarkStartConfirm, ran, store.stored(t))
		}
		h2 := &fakeHost{wall: t0.Add(2 * time.Hour)}
		k2 := h2.keeper(store)
		observe(t, k2)
		if got := status(h2, k2); got != licenseverify.StateActive {
			t.Fatalf("after the fix and restart: state %s, want active", got)
		}
	})
	t.Run("jump that holds a day is recorded", func(t *testing.T) {
		store := seeded(t0)
		h := &fakeHost{wall: t0}
		k := h.keeper(store)
		observe(t, k)
		h.advance(observeEvery)
		h.wall = h.wall.Add(400 * 24 * time.Hour)
		jumped := h.wall
		for range 24 {
			observe(t, k)
			h.advance(observeEvery)
		}
		observe(t, k)
		if !store.stored(t).Equal(jumped.Add(ClockMarkJumpConfirm)) {
			t.Fatalf("a jump that held %s: stored %s, want %s", ClockMarkJumpConfirm, store.stored(t), jumped.Add(ClockMarkJumpConfirm))
		}
		if !strings.Contains(strings.Join(h.logs, "\n"), "recording it") {
			t.Fatalf("an accepted jump must be logged, got %q", h.logs)
		}
	})
	t.Run("restart after a long shutdown waits ClockMarkStartConfirm, then records", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		h := &fakeHost{wall: t0.Add(60 * 24 * time.Hour)}
		k := h.keeper(store)
		observe(t, k)
		if !store.stored(t).Equal(t0) {
			t.Fatalf("a 60-day step at start waits: stored %s", store.stored(t))
		}
		h.advance(ClockMarkStartConfirm - time.Minute)
		observe(t, k)
		if want := t0.Add(ClockMarkStartConfirm - time.Minute); !store.stored(t).Equal(want) {
			t.Fatalf("before %s only the uptime is recorded: stored %s, want %s", ClockMarkStartConfirm, store.stored(t), want)
		}
		h.advance(time.Minute)
		observe(t, k)
		if !store.stored(t).Equal(h.wall) {
			t.Fatalf("after %s of a consistent clock the mark follows: stored %s, clock %s", ClockMarkStartConfirm, store.stored(t), h.wall)
		}
	})
	t.Run("step within ClockMarkMaxStartStep at start is recorded at once", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		h := &fakeHost{wall: t0.Add(ClockMarkMaxStartStep)}
		observe(t, h.keeper(store))
		if !store.stored(t).Equal(h.wall) {
			t.Fatalf("stored %s, want %s", store.stored(t), h.wall)
		}
	})
	t.Run("larger step at start waits ClockMarkStartConfirm (#5971)", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		h := &fakeHost{wall: t0.Add(ClockMarkMaxStartStep + time.Minute)}
		observe(t, h.keeper(store))
		if !store.stored(t).Equal(t0) {
			t.Fatalf("stored %s, want %s", store.stored(t), t0)
		}
	})
}

// TestClockMark_RecoveryAfterRecordedFutureMark: a future mark that was recorded degrades
// the licence once the clock is fixed; lowering the stored mark (what `admin
// license-clock-reset` writes, with every replica stopped) and restarting restores it.
func TestClockMark_RecoveryAfterRecordedFutureMark(t *testing.T) {
	setupLicence(t)
	store := &memStore{}
	store.set(t0.Add(3 * 365 * 24 * time.Hour)) // a jump that held and was recorded
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	observe(t, k)
	if got := status(h, k); got != licenseverify.StateExpired {
		t.Fatalf("premise: a recorded future mark judges the licence there (expired), got %s", got)
	}
	store.set(t0) // the reset, replicas stopped
	h2 := &fakeHost{wall: t0.Add(time.Minute)}
	k2 := h2.keeper(store)
	observe(t, k2)
	if got := status(h2, k2); got != licenseverify.StateActive {
		t.Fatalf("after the reset and restart: state %s, want active", got)
	}
}

// TestClockMark_TwoReplicasWithSkewDoNotFlap: two replicas sharing one store, one 23 hours
// ahead, observe hourly for three days; the licence never degrades on either, the stored
// mark never goes back, and the replica behind never overwrites the one ahead.
func TestClockMark_TwoReplicasWithSkewDoNotFlap(t *testing.T) {
	setupLicence(t)
	store := &memStore{}
	ha := &fakeHost{wall: t0.Add(23 * time.Hour)}
	hb := &fakeHost{wall: t0}
	ka, kb := ha.keeper(store), hb.keeper(store)
	var last time.Time
	for i := range 72 {
		for _, r := range []struct {
			h *fakeHost
			k *ClockMark
		}{{ha, ka}, {hb, kb}} {
			observe(t, r.k)
			if got := status(r.h, r.k); got != licenseverify.StateActive {
				t.Fatalf("hour %d: a replica within a day of the other degraded: %s", i, got)
			}
			s := store.stored(t)
			if s.Before(last) {
				t.Fatalf("hour %d: stored mark went back from %s to %s", i, last, s)
			}
			last = s
		}
		ha.advance(observeEvery)
		hb.advance(observeEvery)
	}
	if !last.Equal(ha.wall.Add(-observeEvery)) {
		t.Fatalf("the mark is the replica ahead's last record: %s, want %s", last, ha.wall.Add(-observeEvery))
	}
}

// TestClockMark_LostSwapReReads: another replica writing between the read and the write
// makes the swap fail; the keeper re-reads and writes only if it is still higher.
func TestClockMark_LostSwapReReads(t *testing.T) {
	store := &memStore{}
	store.set(t0)
	h := &fakeHost{wall: t0.Add(time.Hour)}
	k := h.keeper(store)
	store.beforeCAS = func(s *memStore) { s.val = t0.Add(30 * time.Minute).Format(time.RFC3339Nano) }
	observe(t, k)
	if !store.stored(t).Equal(t0.Add(time.Hour)) {
		t.Fatalf("lower concurrent write: stored %s, want ours", store.stored(t))
	}
	store.beforeCAS = func(s *memStore) { s.val = t0.Add(5 * time.Hour).Format(time.RFC3339Nano) }
	h.advance(observeEvery)
	observe(t, k)
	if !store.stored(t).Equal(t0.Add(5*time.Hour)) || !k.Mark().Equal(t0.Add(5*time.Hour)) {
		t.Fatalf("higher concurrent write wins: stored %s, memory %s", store.stored(t), k.Mark())
	}
}

// TestClockMark_StorageFaults: a read fault at start leaves no mark (Evaluate's verdict, so
// no more is granted than before #5820 and nothing valid is degraded); a later read fault
// keeps the last known mark; a write fault keeps the observation in memory. Every fault is
// logged and returned.
func TestClockMark_StorageFaults(t *testing.T) {
	setupLicence(t)
	boom := errors.New("connection reset")

	store := &memStore{readErr: boom}
	store.val, store.found = t0.Add(10*24*time.Hour).Format(time.RFC3339Nano), true
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	if err := k.Observe(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("read fault: err %v", err)
	}
	if !k.Mark().IsZero() || status(h, k) != licenseverify.StateActive {
		t.Fatalf("read fault at start: mark %s state %s, want none and active", k.Mark(), status(h, k))
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "cannot read the recorded mark") {
		t.Fatalf("a read fault must be logged, got %q", h.logs)
	}

	store.readErr = nil
	observe(t, k)
	if got := rollback(t, h, k); got != licenseverify.StateExpired {
		t.Fatalf("after the fault clears the stored mark applies: %s", got)
	}
	store.readErr = boom
	_ = k.Observe(context.Background())
	if !k.Mark().Equal(t0.Add(10*24*time.Hour)) || rollback(t, h, k) != licenseverify.StateExpired {
		t.Fatalf("a later read fault keeps the last known mark: %s", k.Mark())
	}

	store2 := &memStore{writeErr: boom}
	h2 := &fakeHost{wall: t0}
	k2 := h2.keeper(store2)
	observe(t, k2) // a first start writes nothing before ClockMarkStartConfirm (F2)
	h2.advance(ClockMarkStartConfirm)
	if err := k2.Observe(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("write fault: err %v", err)
	}
	if !k2.Mark().Equal(h2.wall) || store2.found {
		t.Fatalf("write fault: memory %s stored %v, want the observation in memory only", k2.Mark(), store2.found)
	}
}

// TestClockMark_RestoredOlderMarkIsRaised: an older backup restored under a running server
// lowers the stored mark; the next observation writes the higher in-memory one back.
func TestClockMark_RestoredOlderMarkIsRaised(t *testing.T) {
	store := seeded(t0)
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	observe(t, k)
	for range 10 {
		h.advance(observeEvery)
		observe(t, k)
	}
	high := store.stored(t)
	store.set(t0.Add(-90 * 24 * time.Hour)) // the restored backup's mark
	h.wall = h.wall.Add(-48 * time.Hour)    // and a clock behind both, so only memory is higher
	h.mono += observeEvery
	observe(t, k)
	if want := high.Add(observeEvery); !store.stored(t).Equal(want) {
		t.Fatalf("restored older mark: stored %s, want the higher in-memory %s plus the elapsed hour", store.stored(t), want)
	}
}

// TestClockMark_UnreadableValueIsReplaced: a stored value that is not a time counts as no
// mark (logged, never a crash or a degrade) and is replaced by the first record, which waits
// ClockMarkStartConfirm like a first start's (F2).
func TestClockMark_UnreadableValueIsReplaced(t *testing.T) {
	store := &memStore{val: "not-a-time", found: true}
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	observe(t, k)
	h.advance(ClockMarkStartConfirm)
	observe(t, k)
	if !store.stored(t).Equal(h.wall) {
		t.Fatalf("stored %q, want the host clock", store.val)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "not a time") {
		t.Fatalf("an unreadable value must be logged, got %q", h.logs)
	}
}

// TestClockMark_MarkNeverTouchesStorage: the gate reads Mark on every licence check, so it
// must be memory only; a nil keeper reports no mark.
func TestClockMark_MarkNeverTouchesStorage(t *testing.T) {
	store := &memStore{readErr: errors.New("must not be read")}
	k := (&fakeHost{wall: t0}).keeper(store)
	for range 100 {
		_ = k.Mark()
	}
	var nilKeeper *ClockMark
	if !nilKeeper.Mark().IsZero() {
		t.Fatal("nil keeper: want no mark")
	}
}

// TestClockMark_HeldSetBackClockDegrades: the mark also counts the monotonic time that
// really passed, so a clock that is set back and then held there (stepped back again
// before it reaches the mark, by cron or with NTP stopped) cannot keep a licence in date
// or in grace; and a server restarted more often than ClockMarkStartConfirm after a long
// shutdown still moves the mark forward by its uptime instead of freezing it.
func TestClockMark_HeldSetBackClockDegrades(t *testing.T) {
	setupLicence(t)
	expiry := t0.Add(90 * 24 * time.Hour) // testLicence's not_after
	t.Run("clock held a day back", func(t *testing.T) {
		store := seeded(t0)
		h := &fakeHost{wall: t0}
		k := h.keeper(store)
		observe(t, k)
		for h.wall.Before(expiry.Add(3 * 24 * time.Hour)) {
			h.advance(observeEvery)
			observe(t, k)
		}
		if got := status(h, k); got != licenseverify.StateExpiringSoon {
			t.Fatalf("premise: three days past not_after the licence is in grace, got %s", got)
		}
		reached := store.stored(t)
		held := expiry.Add(2 * 24 * time.Hour)
		if st := licenseverify.EvaluateWithClockMark(testTok, testReg, "dep-1", held, 14*24*time.Hour, reached); !st.Grants() {
			t.Fatalf("premise: a clock one day behind the mark is tolerated, got %s", st.State)
		}
		for range 48 { // two days of monotonic time, the wall clock stepped back every hour
			h.mono += observeEvery
			h.wall = held
			observe(t, k)
		}
		if got := rollback(t, h, k); got != licenseverify.StateExpired {
			t.Fatalf("clock held at %s for two days: a licence expiring at the held clock is %s, want expired (mark %s)", held, got, k.Mark())
		}
		if want := reached.Add(48 * observeEvery); !store.stored(t).Equal(want) {
			t.Fatalf("stored mark %s, want %s (the elapsed monotonic time)", store.stored(t), want)
		}
		h2 := &fakeHost{wall: held}
		k2 := h2.keeper(store)
		observe(t, k2)
		if got := rollback(t, h2, k2); got != licenseverify.StateExpired {
			t.Fatalf("restart with the held clock: a licence expiring at the held clock is %s, want expired", got)
		}
	})
	t.Run("restart loop after a long shutdown", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		const uptime = 50 * time.Minute // each process lives less than ClockMarkStartConfirm
		for i := 1; i <= 5; i++ {
			h := &fakeHost{wall: t0.Add(30*24*time.Hour + time.Duration(i-1)*2*time.Hour)}
			k := h.keeper(store)
			observe(t, k)
			for h.mono < uptime {
				h.advance(10 * time.Minute)
				observe(t, k)
			}
			if want := t0.Add(time.Duration(i) * uptime); !store.stored(t).Equal(want) {
				t.Fatalf("restart %d: stored mark %s, want %s (the uptime so far)", i, store.stored(t), want)
			}
		}
	})
}

// stallStore is a ClockMarkStore whose reads block until release is closed: a stalled
// database under a running Observe.
type stallStore struct {
	val     string
	entered chan struct{}
	release chan struct{}
}

func (s *stallStore) GetSystemMetadata(context.Context, string) (string, bool, error) {
	s.entered <- struct{}{}
	<-s.release
	return s.val, true, nil
}

func (s *stallStore) CompareAndSetSystemMetadata(context.Context, string, string, bool, string) (bool, error) {
	return true, nil
}

// TestClockMark_MarkDoesNotWaitForStorage: the gate reads Mark on every licence check, so
// an Observe stuck in a storage call must not block it; Mark keeps returning the last
// known mark until that Observe finishes.
func TestClockMark_MarkDoesNotWaitForStorage(t *testing.T) {
	store := &stallStore{val: t0.Format(time.RFC3339Nano), entered: make(chan struct{}, 1), release: make(chan struct{})}
	close(store.release)
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	observe(t, k)
	<-store.entered
	store.release = make(chan struct{})

	done := make(chan error, 1)
	go func() { done <- k.Observe(context.Background()) }()
	<-store.entered // Observe now holds its lock inside the storage read
	got := make(chan time.Time, 1)
	go func() { got <- k.Mark() }()
	select {
	case m := <-got:
		if !m.Equal(t0) {
			t.Fatalf("Mark during a stalled Observe: %s, want the last known %s", m, t0)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Mark blocked behind an Observe stuck in storage")
	}
	close(store.release)
	if err := <-done; err != nil {
		t.Fatalf("Observe: %v", err)
	}
}
