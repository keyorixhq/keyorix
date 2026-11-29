package authzdiff

import (
	"strings"
	"testing"
)

// TestImpersonationEndControl_IsolatedAcrossCases replays, deterministically,
// the FuzzAuthzDiff report "UNCALIBRATED impersonation.end ... model=denied
// core=allowed(nil) rest=n/a" (AUTHZDIFF-IMPERSONATION-NOV-1). The failure
// needed state from an earlier execution in the same fuzz worker, so it never
// replayed from the single saved input.
//
// The state: impersonation.end's REST positive control (controlAs
// pkImpersonating) ends the bearer's impersonation session, and the End
// handler tombstones that token in the process-global middleware auth cache
// for invalidTokenTTL (10 s). Every leg's world is restored from one template,
// so a principal's token string is the SAME in every world. The next control
// computed inside the window (a new (op, target, arg, layer) key, so a new
// arg) presents the tombstoned token on a fresh world where the session is
// live, gets 401, and the REST leg is dropped as uncalibrated.
//
// The sequence here is the minimal one: the same op for every arg value, in a
// row, each with a cold control cache entry. The principal is a PAT (the
// shape in the report): its own REST leg is a real outcome (403), so the
// control failure shows as uncalibrated:rest.
//
// What this does NOT verify: other process-global state (the invalid-token
// limiter is handled in runLayer as n/a; positive auth-cache entries from
// another world for the template principals' tokens are not covered here).
func TestImpersonationEndControl_IsolatedAcrossCases(t *testing.T) {
	if testing.Short() {
		t.Skip("drives real core+REST legs; skipped under -short")
	}
	var spec opSpec
	for _, s := range withDerived(t, ops()) {
		if s.name == "impersonation.end" {
			spec = s
		}
	}
	if spec.name == "" {
		t.Fatal("impersonation.end is not bound")
	}
	forget := func() {
		controlMu.Lock()
		defer controlMu.Unlock()
		for k := range controls {
			if strings.HasPrefix(k, spec.name+"|") {
				delete(controls, k)
			}
		}
	}
	forget()
	t.Cleanup(forget)
	tg := spec.targets[0]
	for arg := byte(0); arg < 4; arg++ {
		k := caseKey{Op: spec.name, Principal: pkPATFull, Target: tg.String(), Arg: arg, variation: defaultVariation}
		r := runCase(t, spec, k, tg)
		if r.uncalibrated() {
			t.Errorf("arg %d: UNCALIBRATED %s (rest: %s)", arg, r.line(), r.Legs[layerREST].NA)
		}
	}
}
