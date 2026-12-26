package license

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// The clock high-water mark (LICENCE-CLOCK-HWM-1, #5820): the latest wall-clock time this
// deployment has recorded, kept in system_metadata so every replica and every restart shares
// it. The licence gate evaluates with it (licenseverify.EvaluateWithClockMark): a host clock
// more than a day behind the mark is wrong or was set back, and the licence is judged at the
// mark less a day instead of the clock, so setting the clock back never revives an expired
// licence and a wrong clock never takes away a valid one (decision N1 (b), 2026-12-25); the
// keeper logs a WARNING while that lasts. The mark never touches start-up, secrets access or
// unlicensed features; it only changes what the licence grants.
//
// Rules, each enforced in Observe:
//   - The mark only moves forward, by compare-and-set, so replicas never lower it.
//   - The mark also moves forward by the monotonic time this process has run since it
//     last learned the mark, whatever the wall clock says, so a clock that is set back and
//     held there cannot stop it. Each replica credits only its own elapsed time since it
//     read the shared value.
//   - It is written at start, ClockMarkFirstRecord later, then every ClockMarkInterval per
//     replica, and once more on a graceful stop (server/scheduler_license_clock.go). Uptime
//     is the one thing the mark can trust, so it is recorded often: a restart loop loses at
//     most the time since the last record per restart (none on a graceful stop), and only a
//     process killed within ClockMarkFirstRecord of every start leaves the mark where it
//     was (#5970). The time a server is down is never counted; it cannot be measured.
//   - A forward step that the process cannot account for is a jump: at start, more than
//     ClockMarkMaxStartStep past the mark, or any time at all when no mark is recorded yet
//     (a new install, FABLE-INFOSEC-LICENSE-1 F2); while running, a wall clock that moved more than
//     clockMarkSlack beyond the monotonic clock since the last observation. A jump is not
//     recorded until the wall clock has kept tracking the monotonic clock from it for
//     ClockMarkStartConfirm (a step at start) or ClockMarkJumpConfirm (a jump while
//     running), so a bad NTP answer that is corrected within a day, or a wrong boot clock
//     (a fast RTC before NTP corrects it) that is corrected within an hour, leaves no
//     trace (#5971); the largest wrong time ever recorded at once is
//     ClockMarkMaxStartStep, well inside the one-day tolerance of the gate. A jump that
//     held longer is recorded; the offline recovery is `keyorix-server admin
//     license-clock-reset`. A start after more than ClockMarkMaxStartStep of downtime is
//     such a jump too: until it is confirmed the mark lags real time by the downtime. The
//     pending jump lives only in memory, so the confirmation is short: every process that
//     runs ClockMarkStartConfirm clears the lag, and only a server that never runs that
//     long while it is down more than ClockMarkMaxStartStep between lives keeps losing its
//     downtime (REVIEW-6023-DEEP-1). The lag only weakens the check and never degrades a
//     valid licence.
//   - A storage fault never grants more than before and never degrades a valid licence: the
//     last known mark stays in memory (zero until one was read, which is Evaluate's
//     behaviour) and the fault is logged.
//   - A stored mark lower than the one in memory (an older backup restored under a running
//     server) is raised back to the in-memory value: the higher one wins.

// ClockMarkKey is the system_metadata key of the mark (an RFC 3339 UTC time).
const ClockMarkKey = "license_clock_high_water"

// ClockMarkInterval is how often a running server records the mark: the most uptime a
// killed process can fail to record (#5970). One compare-and-set per replica per interval.
const ClockMarkInterval = time.Minute

// ClockMarkFirstRecord is when a starting server first records the mark after its start
// observation. A server killed sooner after every start never moves the mark (#5970).
const ClockMarkFirstRecord = 10 * time.Second

// ClockMarkMaxStartStep is the largest forward step past the mark a starting server records
// at once; a larger one (a downtime longer than this, or a boot clock that is fast) waits
// ClockMarkStartConfirm (#5971). It is the most a wrong boot clock can push the mark ahead.
const ClockMarkMaxStartStep = clockMarkSlack

// ClockMarkStartConfirm is how long a start step larger than ClockMarkMaxStartStep must
// hold before it is recorded. It is short because the pending step is lost on restart: a
// longer window let a server restarted more often than it lose every downtime from the
// mark (REVIEW-6023-DEEP-1).
const ClockMarkStartConfirm = time.Hour

// ClockMarkJumpConfirm is how long a forward jump detected while running must hold before
// it is recorded.
const ClockMarkJumpConfirm = 24 * time.Hour

// clockMarkSlack is the wall-vs-monotonic drift tolerated between observations (NTP slews,
// scheduling delay) before a forward move counts as a jump.
const clockMarkSlack = time.Hour

// ClockMarkStore is the storage the mark needs: the system_metadata reads and
// compare-and-set writes of internal/core/storage.Storage.
type ClockMarkStore interface {
	GetSystemMetadata(ctx context.Context, key string) (string, bool, error)
	CompareAndSetSystemMetadata(ctx context.Context, key, old string, oldFound bool, value string) (bool, error)
}

// ClockMark keeps the mark: the last known value in memory for the gate, and the
// observation state that decides when the wall clock may move it.
type ClockMark struct {
	store ClockMarkStore
	wall  func() time.Time     // wall clock
	mono  func() time.Duration // monotonic time since construction
	logf  func(format string, args ...any)

	// published is the mark the gate reads (Mark). It is separate from mu, which Observe
	// holds across storage I/O, so a slow database never blocks a licence check.
	published atomic.Pointer[time.Time]

	mu       sync.Mutex
	mark     time.Time     // highest mark known (stored, recorded or credited here)
	baseMono time.Duration // monotonic time when mark last changed: mark+(mono-baseMono) has passed
	haveLast bool          // an observation of this process was taken without a jump
	lastWall time.Time
	lastMono time.Duration
	pending  bool // a forward jump is being confirmed
	pendWall time.Time
	pendMono time.Duration
	pendWait time.Duration // ClockMarkStartConfirm or ClockMarkJumpConfirm
	behind   bool          // the last observation found the host clock more than ClockMarkSkew behind the mark
}

// NewClockMark returns a keeper over store using the host clock. Call Observe at start and
// every ClockMarkInterval; hand Mark to licenseverify.Gate.SetClockMark.
func NewClockMark(store ClockMarkStore) *ClockMark {
	start := time.Now()
	return newClockMark(store, time.Now, func() time.Duration { return time.Since(start) }, log.Printf)
}

func newClockMark(store ClockMarkStore, wall func() time.Time, mono func() time.Duration, logf func(string, ...any)) *ClockMark {
	return &ClockMark{store: store, wall: wall, mono: mono, logf: logf}
}

// Mark returns the last known mark (zero when none was read yet). It never touches storage.
func (c *ClockMark) Mark() time.Time {
	if c == nil {
		return time.Time{}
	}
	if p := c.published.Load(); p != nil {
		return *p
	}
	return time.Time{}
}

// raise moves the in-memory mark up to t (never down), restarts the monotonic credit from
// it, and publishes it to the gate. Callers hold c.mu.
func (c *ClockMark) raise(t time.Time, mono time.Duration) {
	if !t.After(c.mark) {
		return
	}
	c.mark, c.baseMono = t, mono
	c.published.Store(&t)
}

// credit raises the mark by the monotonic time elapsed since it last changed. Callers hold
// c.mu.
func (c *ClockMark) credit(mono time.Duration) {
	if !c.mark.IsZero() && mono > c.baseMono {
		c.raise(c.mark.Add(mono-c.baseMono), mono)
	}
}

// Observe reads the stored mark, merges it into memory, and records the host clock (or the
// higher in-memory mark) when the rules allow. A storage fault is logged and returned (for
// the scheduler's outcome); the licence gate keeps the last known mark either way.
func (c *ClockMark) Observe(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now, mono := c.wall().UTC(), c.mono()
	c.credit(mono)

	raw, found, stored, err := c.read(ctx)
	if err != nil {
		c.logf("License clock mark: cannot read the recorded mark: %v (keeping the last known mark %s)", err, fmtMark(c.mark))
		return err
	}
	c.raise(stored, mono)
	target := maxTime(c.mark, c.decide(now, mono))
	c.warnIfBehind(now)
	// Two tries: a lost swap means another replica wrote; re-read and write only if still higher.
	for range 2 {
		if !target.After(stored) {
			return nil
		}
		swapped, werr := c.store.CompareAndSetSystemMetadata(ctx, ClockMarkKey, raw, found, target.Format(time.RFC3339Nano))
		if werr != nil {
			c.logf("License clock mark: cannot record %s: %v (kept in memory)", fmtMark(target), werr)
			c.raise(target, mono)
			return werr
		}
		if swapped {
			c.raise(target, mono)
			return nil
		}
		if raw, found, stored, err = c.read(ctx); err != nil {
			c.logf("License clock mark: cannot re-read the recorded mark: %v (kept %s in memory)", err, fmtMark(target))
			c.raise(target, mono)
			return err
		}
		c.raise(stored, mono)
		target = maxTime(target, c.mark)
	}
	c.raise(target, mono) // two lost swaps: keep it here, the next observation writes it
	return nil
}

// read returns the stored raw value and its time. An unparseable value counts as no mark
// (it is replaced by the next write), and is logged.
func (c *ClockMark) read(ctx context.Context) (raw string, found bool, t time.Time, err error) {
	raw, found, err = c.store.GetSystemMetadata(ctx, ClockMarkKey)
	if err != nil || !found {
		return raw, found, time.Time{}, err
	}
	t, perr := time.Parse(time.RFC3339Nano, raw)
	if perr != nil {
		c.logf("License clock mark: the recorded value is not a time (%d bytes); treating it as unset", len(raw))
		return raw, found, time.Time{}, nil
	}
	return raw, found, t.UTC(), nil
}

// decide applies the jump rules to the host clock reading and returns the time to record,
// or zero for none.
func (c *ClockMark) decide(now time.Time, mono time.Duration) time.Time {
	var jump bool
	if c.haveLast {
		jump = now.Sub(c.lastWall)-(mono-c.lastMono) > clockMarkSlack
	} else {
		// No mark at all (a new install) is a step of unknown size: it waits
		// ClockMarkStartConfirm like any other start step, so a wrong first boot clock
		// is not recorded at once (FABLE-INFOSEC-LICENSE-1 F2).
		jump = c.mark.IsZero() || now.Sub(c.mark) > ClockMarkMaxStartStep
	}
	if !jump {
		c.pending = false
		c.haveLast, c.lastWall, c.lastMono = true, now, mono
		if now.After(c.mark) {
			return now
		}
		return time.Time{}
	}
	if c.pending {
		drift := now.Sub(c.pendWall) - (mono - c.pendMono)
		if drift <= clockMarkSlack && drift >= -clockMarkSlack {
			if mono-c.pendMono < c.pendWait {
				return time.Time{}
			}
			if c.mark.IsZero() {
				c.logf("License clock mark: the host clock has run steadily for %s since the first start; recording %s as the first mark",
					c.pendWait, fmtMark(now))
			} else {
				c.logf("License clock mark: the host clock has stayed %s ahead of the recorded mark %s for %s; recording it",
					now.Sub(c.mark).Round(time.Minute), fmtMark(c.mark), c.pendWait)
			}
			c.pending = false
			c.haveLast, c.lastWall, c.lastMono = true, now, mono
			return now
		}
	}
	c.pending, c.pendWall, c.pendMono = true, now, mono
	c.pendWait = ClockMarkJumpConfirm
	if !c.haveLast {
		c.pendWait = ClockMarkStartConfirm
	}
	if c.mark.IsZero() {
		c.logf("License clock mark: no time is recorded yet (first start); the host clock (%s) is recorded once it has run steadily for %s",
			fmtMark(now), c.pendWait)
		return time.Time{}
	}
	c.logf("License clock mark: the host clock (%s) is %s ahead of the recorded mark %s (a downtime that long, or a clock that is fast); it is recorded once it has run steadily for %s",
		fmtMark(now), now.Sub(c.mark).Round(time.Minute), fmtMark(c.mark), c.pendWait)
	return time.Time{}
}

// warnIfBehind logs a WARNING when the host clock falls more than
// licenseverify.ClockMarkSkew behind the mark (the gate then judges the licence at the mark
// instead of the clock) and a line when it is back within it; once per change, not per
// observation. Callers hold c.mu.
func (c *ClockMark) warnIfBehind(now time.Time) {
	behind := !c.mark.IsZero() && now.Before(c.mark.Add(-licenseverify.ClockMarkSkew))
	if behind == c.behind {
		return
	}
	c.behind = behind
	if behind {
		c.logf("WARNING: License clock mark: this host's clock (%s) is %s behind the latest time this deployment has recorded (%s): the clock is wrong or was set back; the licence is judged at %s until the clock is corrected (if the recorded time itself is wrong, see keyorix-server admin license-clock-reset)",
			fmtMark(now), c.mark.Sub(now).Round(time.Minute), fmtMark(c.mark), fmtMark(c.mark.Add(-licenseverify.ClockMarkSkew)))
		return
	}
	c.logf("License clock mark: this host's clock (%s) is again within %s of the recorded mark %s; the licence is judged at the host clock",
		fmtMark(now), licenseverify.ClockMarkSkew, fmtMark(c.mark))
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func fmtMark(t time.Time) string {
	if t.IsZero() {
		return "(none)"
	}
	return t.UTC().Format(time.RFC3339)
}
