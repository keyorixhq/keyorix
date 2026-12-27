package core

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// clockRecTB records what runClockFuzzInput would have reported through
// t.Errorf, so two worlds can be compared verdict for verdict.
type clockRecTB struct {
	testing.TB
	msgs []string
}

func (r *clockRecTB) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}
func (r *clockRecTB) Helper() {}

// clockGateCorpus is the fuzz seeds plus a deterministic spread over every
// credential kind, boundary mode and step-back choice, so the gate exercises
// the paths the watermarks guard (a clock moved far past expiry, then back).
func clockGateCorpus() [][]byte {
	corpus := [][]byte{
		{0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		{2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2},
		{0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	}
	seeds := len(corpus)
	rng := rand.New(rand.NewSource(20261227))
	for cred := range byte(3) {
		for mode := range byte(4) {
			for back := range byte(2) {
				in := make([]byte, 20)
				rng.Read(in)
				in[0], in[1], in[10] = cred, mode, back
				corpus = append(corpus, in)
			}
		}
	}
	for range 40 {
		in := make([]byte, 20)
		rng.Read(in)
		in[10] |= 1
		corpus = append(corpus, in)
	}
	return thinGateCorpus(corpus, seeds)
}

func clockVerdicts(t *testing.T, mk func() *clockFuzzWorld, corpus [][]byte) []string {
	t.Helper()
	out := make([]string, len(corpus))
	for i, in := range corpus {
		rec := &clockRecTB{TB: t}
		w := mk()
		runClockFuzzInput(rec, w, in)
		out[i] = strings.Join(rec.msgs, " | ") + " || " + clockWorldState(t, w)
	}
	return out
}

// clockWorldState is what a verdict cannot show: the probe result and the
// state the input left behind. The probe renews the lease at t0-5min, which
// only a correctly seeded lease watermark refuses; the snapshot lists both
// core watermarks and the row count of every table, so a state difference the
// oracles happen not to observe still turns the gate red.
func clockWorldState(t *testing.T, w *clockFuzzWorld) string {
	t.Helper()
	w.clock.t = w.t0.Add(-5 * time.Minute)
	_, probeErr := w.core.RenewLease(context.Background(), w.leaseID, int(clockFuzzCredentialTTL.Seconds()), 1)

	w.core.authTokenClockWatermarkMu.Lock()
	authWM := w.core.authTokenClockWatermark
	w.core.authTokenClockWatermarkMu.Unlock()
	w.core.dynamicSecretsClockWatermarkMu.Lock()
	leaseWM := w.core.dynamicSecretsClockWatermark
	w.core.dynamicSecretsClockWatermarkMu.Unlock()

	var tables []string
	if err := w.db.Raw("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").Scan(&tables).Error; err != nil {
		t.Fatalf("list tables: %v", err)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "probe=%v authWM=%d leaseWM=%d", probeErr, authWM.UnixNano(), leaseWM.UnixNano())
	for _, tbl := range tables {
		var n int64
		if err := w.db.Raw("SELECT COUNT(*) FROM `" + tbl + "`").Scan(&n).Error; err != nil {
			t.Fatalf("count %s: %v", tbl, err)
		}
		fmt.Fprintf(&sb, " %s=%d", tbl, n)
	}
	return sb.String()
}

func clockDiffs(want, got []string) []int {
	var d []int
	for i := range want {
		if want[i] != got[i] {
			d = append(d, i)
		}
	}
	return d
}

// TestClockFuzzTemplateEquivalence: every input gives the identical verdict on
// a world built from scratch and on a world restored from the per-worker
// template, in corpus order and in reverse.
func TestClockFuzzTemplateEquivalence(t *testing.T) {
	corpus := clockGateCorpus()
	fresh := clockFreshVerdicts(t, corpus)
	tpl := newClockFuzzTemplate(t)
	fwd := clockVerdicts(t, func() *clockFuzzWorld { return tpl.newWorld(t) }, corpus)
	if d := clockDiffs(fresh, fwd); len(d) > 0 {
		t.Fatalf("template restore diverges from a fresh build (forward) on %d/%d inputs, first %d: fresh=%q restored=%q", len(d), len(corpus), d[0], fresh[d[0]], fwd[d[0]])
	}
	rev := slices.Clone(corpus)
	slices.Reverse(rev)
	revV := clockVerdicts(t, func() *clockFuzzWorld { return tpl.newWorld(t) }, rev)
	slices.Reverse(revV)
	if d := clockDiffs(fresh, revV); len(d) > 0 {
		t.Fatalf("template restore diverges from a fresh build (reversed) on %d/%d inputs, first %d", len(d), len(corpus), d[0])
	}
}

// TestClockFuzzTemplateEquivalence_PlantedLeak proves the gate can fail: a
// "reuse" that keeps ONE world across inputs (so the core's clock watermarks
// and the lease row survive) must be reported as diverging.
func TestClockFuzzTemplateEquivalence_PlantedLeak(t *testing.T) {
	corpus := clockGateCorpus()
	fresh := clockFreshVerdicts(t, corpus)
	tpl := newClockFuzzTemplate(t)
	shared := tpl.newWorld(t)
	leaky := clockVerdicts(t, func() *clockFuzzWorld { return shared }, corpus)
	d := clockDiffs(fresh, leaky)
	if len(d) == 0 {
		t.Fatalf("planted leak (one world shared across inputs) was NOT detected: the gate is vacuous")
	}
	t.Logf("planted leak detected on %d/%d inputs", len(d), len(corpus))
}

// clockBuildAdvancingWatermarks is buildClockFuzzWorld plus a step that moves
// both core watermarks to t0, the way a future change to the build (a login
// that validates its session, a lease renewal) would.
func clockBuildAdvancingWatermarks(tb testing.TB) *clockFuzzWorld {
	tb.Helper()
	w := buildClockFuzzWorld(tb)
	w.clock.t = w.t0
	ctx := context.Background()
	if _, _, err := w.core.ValidateSessionToken(ctx, w.sessionToken); err != nil {
		tb.Fatalf("planted build step: validate session: %v", err)
	}
	_, _ = w.core.RenewLease(ctx, w.leaseID, int(clockFuzzCredentialTTL.Seconds()), 1)
	return w
}

// TestClockFuzzTemplateEquivalence_WatermarkOmitted is the red check for the
// two lines of newWorld that copy the core's clock watermarks. Today's build
// leaves both watermarks at zero, so those lines carry nothing and omitting
// them cannot change any result; the check therefore plants a build that does
// advance both (clockBuildAdvancingWatermarks) and requires that a template
// leaving either copy out diverges from the fresh build, while the template
// with both copies still matches. The verdicts alone cannot show the
// difference (every oracle moves the clock forward first), so this goes red
// only because the gate also compares the watermarks and a lease renewal
// probe at t0-5min.
func TestClockFuzzTemplateEquivalence_WatermarkOmitted(t *testing.T) {
	// The same number of inputs for each credential kind: an input shows a
	// missing watermark only when its own credential does not advance it.
	perCred := max(2, 8/gateStride)
	var corpus [][]byte
	taken := map[byte]int{}
	for _, in := range clockGateCorpus() {
		if cred := in[0] % 3; taken[cred] < perCred {
			taken[cred]++
			corpus = append(corpus, in)
		}
	}
	fresh := clockVerdicts(t, func() *clockFuzzWorld { return clockBuildAdvancingWatermarks(t) }, corpus)
	tpl := newClockFuzzTemplateFrom(t, clockBuildAdvancingWatermarks)
	if tpl.authWM.IsZero() || tpl.leaseWM.IsZero() {
		t.Fatalf("planted build left a watermark at zero (auth=%v lease=%v): the check cannot see the copies", tpl.authWM, tpl.leaseWM)
	}
	if d := clockDiffs(fresh, clockVerdicts(t, func() *clockFuzzWorld { return tpl.newWorld(t) }, corpus)); len(d) > 0 {
		t.Fatalf("template with both watermark copies diverges from the planted build on %d/%d inputs", len(d), len(corpus))
	}
	for name, mut := range map[string]func(*clockFuzzTemplate){
		"auth watermark":  func(tp *clockFuzzTemplate) { tp.authWM = time.Time{} },
		"lease watermark": func(tp *clockFuzzTemplate) { tp.leaseWM = time.Time{} },
	} {
		broken := *tpl
		mut(&broken)
		got := clockVerdicts(t, func() *clockFuzzWorld { return broken.newWorld(t) }, corpus)
		d := clockDiffs(fresh, got)
		if len(d) == 0 {
			t.Fatalf("template without the %s copy was NOT detected: the gate is too weak", name)
		}
		t.Logf("template without the %s copy detected on %d/%d inputs", name, len(d), len(corpus))
	}
}

var (
	clockFreshOnce sync.Once
	clockFreshV    []string
)

// clockFreshVerdicts is the from-scratch reference for the gate corpus. The
// 71 fresh builds are the slow part of the gate, so the three tests share one
// run (the corpus is deterministic).
func clockFreshVerdicts(t *testing.T, corpus [][]byte) []string {
	t.Helper()
	clockFreshOnce.Do(func() {
		clockFreshV = clockVerdicts(t, func() *clockFuzzWorld { return buildClockFuzzWorld(t) }, corpus)
	})
	if clockFreshV == nil {
		t.Fatalf("fresh reference run failed in an earlier test")
	}
	return clockFreshV
}
