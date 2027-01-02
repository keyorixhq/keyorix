package admission

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/keyorixhq/keyorix/internal/config"
)

// fakeClock is the readiness clock of these tests; the limiter's own 1 ms
// wait still runs on the real clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeCap is a ClusterCap that allows (or refuses) the switch and counts calls.
type fakeCap struct {
	mu         sync.Mutex
	allow      bool
	holds      bool
	tries      int
	beats      []bool
	beatErr    error
	tryMarkErr error
	left       int
}

func (f *fakeCap) Beat(_ context.Context, overloaded bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beats = append(f.beats, overloaded)
	return f.holds && f.beatErr == nil, f.beatErr
}

func (f *fakeCap) Leave(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.left++
	return nil
}

func (f *fakeCap) TryMarkOverloaded(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tries++
	return f.allow && f.tryMarkErr == nil, f.tryMarkErr
}

// readinessRig is a real Limiter with max_in_flight limit, every slot held, a
// fake readiness clock and a fake cluster cap.
type readinessRig struct {
	t     *testing.T
	l     *Limiter
	r     *Readiness
	clk   *fakeClock
	cap   *fakeCap
	held  []func()
	limit int
}

func newReadinessRig(t *testing.T, limit int) *readinessRig {
	t.Helper()
	l := New(config.AdmissionConfig{Enabled: true, MaxInFlight: limit, MaxWait: "1ms"})
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	fc := &fakeCap{allow: true, holds: true}
	l.readiness.now = clk.Now
	l.readiness.cap = fc
	g := &readinessRig{t: t, l: l, r: l.readiness, clk: clk, cap: fc, limit: limit}
	for range limit {
		g.hold()
	}
	clk.Add(time.Minute) // the setup's own decisions fall outside every window below
	t.Cleanup(func() {
		for _, rel := range g.held {
			rel()
		}
	})
	return g
}

func (g *readinessRig) hold() {
	g.t.Helper()
	rel, refused := g.l.Admit(context.Background(), HTTP, Normal)
	if refused != Admitted {
		g.t.Fatalf("hold: refused (%s) with %d of %d held", refused, len(g.held), g.limit)
	}
	g.held = append(g.held, rel)
}

func (g *readinessRig) releaseOne() {
	g.held[len(g.held)-1]()
	g.held = g.held[:len(g.held)-1]
}

// second spends one readiness-clock second: `refusals` requests refused by
// the full limiter and `admits` requests admitted through one freed slot,
// then moves the clock on and evaluates the rules.
func (g *readinessRig) second(refusals, admits int) {
	g.t.Helper()
	for range refusals {
		if _, refused := g.l.Admit(context.Background(), HTTP, Normal); refused == Admitted {
			g.t.Fatal("the full limiter admitted a request")
		}
	}
	if admits > 0 {
		g.releaseOne()
		for range admits {
			rel, refused := g.l.Admit(context.Background(), HTTP, Normal)
			if refused != Admitted {
				g.t.Fatalf("admit with a free slot refused: %s", refused)
			}
			rel()
		}
		g.hold()
	}
	g.clk.Add(time.Second)
	g.r.Tick(context.Background())
}

// TestReadiness_OverloadedNeedsSustainedRefusals is ADR-142 section 8 rule 1:
// refusals in each of the last 10 one-second buckets AND at least 5 percent of
// the window's decisions refused, and only through the cluster cap.
func TestReadiness_OverloadedNeedsSustainedRefusals(t *testing.T) {
	t.Run("nine seconds are not enough, the tenth is", func(t *testing.T) {
		g := newReadinessRig(t, 2)
		toOverloaded := testutil.ToFloat64(readinessTransitions.WithLabelValues("overloaded"))
		for i := 1; i < EntryWindow; i++ {
			g.second(3, 0)
			if g.r.Overloaded() {
				t.Fatalf("overloaded after %d seconds of refusals; needs %d", i, EntryWindow)
			}
		}
		if g.cap.tries != 0 {
			t.Fatalf("the cluster cap was asked %d times before the window was full", g.cap.tries)
		}
		g.second(3, 0)
		if !g.r.Overloaded() {
			t.Fatalf("not overloaded after %d seconds of refusals", EntryWindow)
		}
		if g.cap.tries != 1 {
			t.Fatalf("the switch must go through the cluster cap once, got %d", g.cap.tries)
		}
		if got := testutil.ToFloat64(readinessOverloaded); got != 1 {
			t.Fatalf("keyorix_readiness_overloaded = %v, want 1", got)
		}
		if d := testutil.ToFloat64(readinessTransitions.WithLabelValues("overloaded")) - toOverloaded; d != 1 {
			t.Fatalf("transitions_total{to=overloaded} moved by %v, want 1", d)
		}
	})

	t.Run("one calm second restarts the window", func(t *testing.T) {
		g := newReadinessRig(t, 2)
		for i := range EntryWindow + 4 {
			if i == 4 {
				g.second(0, 5)
			} else {
				g.second(3, 0)
			}
			if g.r.Overloaded() {
				t.Fatalf("overloaded at second %d although second 5 refused nothing", i+1)
			}
		}
		g.second(3, 0)
		if !g.r.Overloaded() {
			t.Fatal("not overloaded after 10 full seconds following the calm one")
		}
	})

	t.Run("below five percent refused stays ready", func(t *testing.T) {
		g := newReadinessRig(t, 2)
		for range EntryWindow + 5 {
			g.second(1, 20) // 1 refused of 22 decisions (20 admits and the re-hold) = 4.5 %
		}
		if g.r.Overloaded() {
			t.Fatal("overloaded with 4.5 percent refused")
		}
	})

	t.Run("exactly five percent refused is enough", func(t *testing.T) {
		g := newReadinessRig(t, 2)
		for range EntryWindow {
			g.second(1, 18) // 1 refused of 20 decisions (18 admits and the re-hold) = 5 %
		}
		if !g.r.Overloaded() {
			t.Fatal("not overloaded with 5 percent refused in every second")
		}
	})

	t.Run("the cap refusing keeps the replica ready", func(t *testing.T) {
		g := newReadinessRig(t, 2)
		g.cap.allow = false
		for range EntryWindow + 5 {
			g.second(3, 0)
		}
		if g.r.Overloaded() {
			t.Fatal("overloaded although the cluster cap refused the switch")
		}
		if g.cap.tries == 0 {
			t.Fatal("the cluster cap was never asked")
		}
	})

	t.Run("no cluster cap: never overloaded", func(t *testing.T) {
		g := newReadinessRig(t, 2)
		g.r.cap = nil
		for range EntryWindow + 5 {
			g.second(3, 0)
		}
		if g.r.Overloaded() {
			t.Fatal("overloaded without a cluster cap (single node)")
		}
	})

	t.Run("exempt requests are not decisions", func(t *testing.T) {
		g := newReadinessRig(t, 2)
		for range EntryWindow {
			for range 100 {
				rel, _ := g.l.Admit(context.Background(), HTTP, Narrowing)
				rel()
			}
			g.second(1, 0)
		}
		if !g.r.Overloaded() {
			t.Fatal("exempt requests diluted the refusal share")
		}
	})
}

// TestReadiness_ExportSubLimitIsNotOverload: refusals by the export
// sub-limit while normal slots are free never make the replica overloaded.
func TestReadiness_ExportSubLimitIsNotOverload(t *testing.T) {
	l := New(config.AdmissionConfig{Enabled: true, MaxInFlight: 4, ExportMaxInFlight: 1, MaxWait: "1ms"})
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	l.readiness.now = clk.Now
	l.readiness.cap = &fakeCap{allow: true, holds: true}
	rel, refused := l.Admit(context.Background(), HTTP, Export)
	if refused != Admitted {
		t.Fatalf("first export refused: %s", refused)
	}
	defer rel()
	for range 3 * EntryWindow {
		for range 3 {
			if _, refused := l.Admit(context.Background(), HTTP, Export); refused == Admitted {
				t.Fatal("the export sub-limit admitted a second export")
			}
		}
		clk.Add(time.Second)
		l.readiness.Tick(context.Background())
	}
	if l.readiness.Overloaded() {
		t.Fatal("export sub-limit refusals made the replica overloaded with normal slots free")
	}
}

// TestReadiness_ExitNeedsCalm is rule 2: ready again only after 15 s with no
// refusal AND in-flight below half the limit.
func TestReadiness_ExitNeedsCalm(t *testing.T) {
	overloadedRig := func(t *testing.T) *readinessRig {
		g := newReadinessRig(t, 4)
		for range EntryWindow {
			g.second(3, 0)
		}
		if !g.r.Overloaded() {
			t.Fatal("setup: not overloaded")
		}
		return g
	}

	t.Run("fifteen calm seconds", func(t *testing.T) {
		g := overloadedRig(t)
		toReady := testutil.ToFloat64(readinessTransitions.WithLabelValues("ready"))
		for range 3 {
			g.releaseOne()
		}
		// The last refusal was 1 s before the first calm tick.
		for i := 1; i < 14; i++ {
			g.second(0, 0)
			if !g.r.Overloaded() {
				t.Fatalf("ready %d s after the last refusal; needs 15", i+1)
			}
		}
		g.second(0, 0)
		if g.r.Overloaded() {
			t.Fatal("still overloaded 15 s after the last refusal with in-flight below half")
		}
		if got := testutil.ToFloat64(readinessOverloaded); got != 0 {
			t.Fatalf("keyorix_readiness_overloaded = %v, want 0", got)
		}
		if d := testutil.ToFloat64(readinessTransitions.WithLabelValues("ready")) - toReady; d != 1 {
			t.Fatalf("transitions_total{to=ready} moved by %v, want 1", d)
		}
		if n := len(g.cap.beats); n == 0 || g.cap.beats[n-1] {
			t.Fatalf("leaving overloaded must clear the presence flag at once, beats %v", g.cap.beats)
		}
	})

	t.Run("in-flight at half the limit keeps it overloaded", func(t *testing.T) {
		g := overloadedRig(t)
		g.releaseOne()
		g.releaseOne() // two of four held: half, not below
		for range 30 {
			g.second(0, 0)
			if !g.r.Overloaded() {
				t.Fatal("ready with in-flight at half the limit")
			}
		}
		g.releaseOne()
		g.second(0, 0)
		if g.r.Overloaded() {
			t.Fatal("still overloaded after the calm with in-flight below half")
		}
	})

	t.Run("a refusal during the calm restarts the fifteen seconds", func(t *testing.T) {
		g := overloadedRig(t)
		for range 10 {
			g.second(0, 0)
		}
		g.second(1, 0)
		for range 3 {
			g.releaseOne()
		}
		for i := 1; i < 14; i++ {
			g.second(0, 0)
			if !g.r.Overloaded() {
				t.Fatalf("ready %d s after the last refusal", i+1)
			}
		}
		g.second(0, 0)
		if g.r.Overloaded() {
			t.Fatal("not ready 15 s after the last refusal")
		}
	})

	t.Run("the cap no longer holding ends overloaded at the next beat", func(t *testing.T) {
		g := overloadedRig(t)
		g.cap.holds = false // no other live replica, or half or more overloaded
		_ = g.r.Beat(context.Background())
		if g.r.Overloaded() {
			t.Fatal("still overloaded although the cap no longer holds")
		}
		if n := len(g.cap.beats); n < 2 || !g.cap.beats[n-2] || g.cap.beats[n-1] {
			t.Fatalf("the reset must rewrite the row without the flag at once, beats %v", g.cap.beats)
		}
	})

	t.Run("the cap holding keeps overloaded across beats", func(t *testing.T) {
		g := overloadedRig(t)
		for range 3 {
			_ = g.r.Beat(context.Background())
		}
		if !g.r.Overloaded() {
			t.Fatal("a beat reset an overloaded replica the cap still allows")
		}
	})
}
