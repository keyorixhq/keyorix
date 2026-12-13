package pgxhostile

// resguard_pgx_claims_test.go — the server-CLAIMED-size branches of the pgx
// budgets: calibration seeds, a bound for each claim, and the proof the budgets
// still fire.
//
// WHY: a reply of a dozen bytes can make the client size an allocation from a
// number the server claims, before the body is validated. Two such claims exist on
// the reply path, and the benign calibration corpus reached neither of them:
//
//   - a message LENGTH: the client sizes one read buffer from it. The product caps
//     it (pgxlimits.MaxProtocolMessageBodyLen).
//   - an ELEMENT COUNT: a row-shaped message carries a 16-bit count and the client
//     sizes a slice of that many entries from it. The product does not cap it; the
//     wire format does (65535 entries), so the largest such allocation is
//     65535 x sizeof([]byte).
//
// A budget calibrated only on benign replies (about 90 KB) plus one 1 MiB buffer
// sat below the count branch (about 1.6 MB), so a cold process, which is every fuzz
// worker and every single-input replay, failed deterministically on a 7-33 byte
// input. The earlier explanation, a warm buffer pool, is wrong: the cost is the
// same cold, after the seeds and on repeat calls (measured, see the PR).
//
// What this does NOT cover: other claimed sizes in message types or library
// versions not on the reply path of these four targets. The sweep behind the list
// below (every message type byte, a maximal count in a tiny body, all four
// targets) found one count branch above 200 KB; a new library version needs the
// sweep repeated, which is what the committed-budget test below catches by failing.

import (
	"math"
	"reflect"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
	"github.com/keyorixhq/keyorix/internal/pgxlimits"
)

// pgxClaimedCountBound is the largest allocation a 16-bit element count can make
// the client request: every entry is one slice header. Derived, not chosen.
var pgxClaimedCountBound = float64(math.MaxUint16) * float64(reflect.TypeFor[[]byte]().Size())

// pgxClaimedBound is the term added to each length-prefixed target's calibrated
// ceiling (UseBoundedAbsolute): the largest cost one claimed size can add, over the
// two claim kinds above.
func pgxClaimedBound() float64 {
	return max(float64(pgxlimits.MaxProtocolMessageBodyLen), pgxClaimedCountBound)
}

// pgxClaimHeader is a message header claiming bodyLen body bytes and nothing more.
func pgxClaimHeader(typ byte, bodyLen uint32) []byte {
	n := bodyLen + 4
	return []byte{typ, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// pgxHostileClaims are the claimed-size seeds, valid for every target: a length
// just above the product cap, a length at the cap, a length far above it, and the
// largest element count in a 2-byte body.
func pgxHostileClaims() [][]byte {
	limit := uint32(pgxlimits.MaxProtocolMessageBodyLen)
	return [][]byte{
		pgxClaimHeader('D', limit+1),
		pgxClaimHeader('D', limit),
		pgxClaimHeader('D', 0x7ffffff0),
		append(pgxClaimHeader('D', 2), 0xff, 0xff),
	}
}

// addPgxHostileClaims registers the claimed-size seeds on a fuzz target.
func addPgxHostileClaims(f *testing.F) {
	for _, s := range pgxHostileClaims() {
		f.Add(s)
	}
}

// pgxVerifyClaimsFit measures every claimed-size seed against b (every input
// sampled, so none is skipped) and reports each one that fires. It is the check
// that the calibration reached these branches: used when regenerating and against
// the committed budgets.
func pgxVerifyClaimsFit(t *testing.T, b resguard.Budget, name string, drive func(*testing.T, []byte)) (worst uint64) {
	t.Helper()
	probe := resguard.New(t, resguard.Options{SampleEvery: 1})
	pgxWarm(t)
	for i, seed := range pgxHostileClaims() {
		cost := probe.Measure(len(seed), func() { drive(t, seed) })
		if b.Check(func(f string, a ...any) { t.Errorf("%s claim seed %d: "+f, append([]any{name, i}, a...)...) }, cost) {
			continue
		}
		worst = max(worst, cost.AllocBytes)
	}
	return worst
}

// TestResguardPgxClaimsFitCommittedBudgets: every claimed-size seed passes the
// COMMITTED budget of every length-prefixed target, measured with every input
// sampled. The fuzz functions replay the same seeds, but the probe samples one
// input in 32, so a whole-function replay never measures them; this does.
func TestResguardPgxClaimsFitCommittedBudgets(t *testing.T) {
	for _, tgt := range pgxCalTargets() {
		if !tgt.lengthPrefixed {
			continue
		}
		b, err := resguard.LoadBudget(tgt.path)
		if err != nil {
			t.Fatalf("%s: %v", tgt.path, err)
		}
		worst := pgxVerifyClaimsFit(t, b, tgt.name, tgt.drive)
		ceiling := b.Meters["alloc_bytes"].AbsMax
		t.Logf("%s: worst claimed-size alloc=%d ceiling=%.0f headroom=%.0f (%.1f%% of ceiling)",
			tgt.name, worst, ceiling, ceiling-float64(worst), 100*(ceiling-float64(worst))/ceiling)
	}
}

// TestResguardPgxCapMutationFiresBudget is the proof the claimed-size term does not
// hide a product regression. Raising the per-message bound to 2 MiB, or removing it,
// makes a claimed length cost more than the committed ceiling of every target, and
// the same claim at the shipped bound does not. The override stands in for editing
// pgxlimits.MaxProtocolMessageBodyLen (no production file is touched);
// TestCommittedBudgetsCarryTheCurrentProductBound is the other half: changing the
// constant without recalibrating fails there.
func TestResguardPgxCapMutationFiresBudget(t *testing.T) {
	cases := []struct {
		name  string
		bound int    // what the product would enforce
		claim uint32 // body length the hostile server claims
	}{
		{"shipped bound, claim at the bound", pgxlimits.MaxProtocolMessageBodyLen, pgxlimits.MaxProtocolMessageBodyLen},
		{"bound raised to 2 MiB", 2 << 20, 2 << 20},
		{"bound removed", 0, 16 << 20},
	}
	for _, tgt := range pgxCalTargets() {
		if !tgt.lengthPrefixed {
			continue
		}
		b, err := resguard.LoadBudget(tgt.path)
		if err != nil {
			t.Fatalf("%s: %v", tgt.path, err)
		}
		for i, tc := range cases {
			bound := tc.bound
			pgxBodyLenOverride = &bound
			probe := resguard.New(t, resguard.Options{SampleEvery: 1})
			pgxWarm(t)
			seed := pgxClaimHeader('D', tc.claim)
			cost := probe.Measure(len(seed), func() { tgt.drive(t, seed) })
			pgxBodyLenOverride = nil
			fired := b.Check(func(string, ...any) {}, cost)
			t.Logf("%s / %s: alloc=%d ceiling=%.0f fired=%v", tgt.name, tc.name, cost.AllocBytes, b.Meters["alloc_bytes"].AbsMax, fired)
			if wantFire := i > 0; fired != wantFire {
				t.Errorf("%s / %s: budget fired=%v, want %v (alloc=%d, ceiling=%.0f)",
					tgt.name, tc.name, fired, wantFire, cost.AllocBytes, b.Meters["alloc_bytes"].AbsMax)
			}
		}
	}
}
