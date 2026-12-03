package authzdiff

import (
	"os"
	"strings"
	"testing"
)

// TestV5r1StrictSweep is a deterministic, env-free strict check over the V5R1
// bindings (ops_v5r1_test.go). It runs the named principals AND the generated
// permission-set variations so the secrets.write gate and the owner-only rule are
// exercised in both directions.
//
// secret.transfer_ownership: route gate secrets.write per secret; core additionally
// requires the CURRENT OWNER (admin for arg 0). Positive control: the global admin,
// who owns every fixture secret.
//
// Strict rule: zero uncalibrated cases and zero "unexplained" cases.
//
// What this check does NOT verify: see ops_v5r1_test.go (recovery path, new-owner
// ceiling as a separate decision, persistence, project B, gRPC).
func TestV5r1StrictSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("V5R1 strict check drives real core+REST legs; skipped under -short")
	}
	tally := &sweepTally{disBuckets: map[string]int{}, gapBuckets: map[string]int{}}
	for _, spec := range withDerived(t, ops()) {
		if !isV5r1Op(spec.name) {
			continue
		}
		spec := spec
		t.Run(spec.name, func(t *testing.T) {
			probe := newLeg(t, layerCore)
			defer probe.close()
			for _, tg := range spec.targets {
				for _, arg := range argsFor(spec) {
					if spec.invalidArg != nil && spec.invalidArg(tg, arg) {
						continue
					}
					run := func(pk principalKind, v variation) {
						k := caseKey{Op: spec.name, Principal: pk, Target: tg.String(), Arg: arg, variation: v}
						r := runCase(t, spec, k, tg)
						sink.write(r)
						tally.add(t, r)
					}
					for _, pk := range namedPrincipalKinds {
						run(pk, defaultVariation)
					}
					for _, g := range genVariations(requirementPerms(probe, spec, tg, arg), tg) {
						run(g.pk, g.v)
					}
				}
			}
		})
	}
	t.Logf("V5R1 check: %d cases, %d with an O1/O2 class, %d uncalibrated", tally.n, tally.dis, tally.uncalibrated)
	t.Logf("partition of O1/O2 cases: %v", tally.disBuckets)
	t.Logf("partition of mapping-gap-only cases: %v", tally.gapBuckets)
	if tally.uncalibrated > 0 {
		t.Errorf("%d uncalibrated V5R1 cases: the admin positive control was not allowed — fix the op binding or the fixture", tally.uncalibrated)
	}
	if tally.disBuckets["unexplained"] > 0 || tally.gapBuckets["unexplained"] > 0 {
		t.Errorf("unexplained V5R1 cases present: a disagreement or mapping gap no known waiver absorbs")
	}
	if tally.n < 4 {
		t.Errorf("only %d cases ran — too few (bug in op list or target selection)", tally.n)
	}
}

// TestSecretTransferOwnershipRouterGatePresent anchors the transfer-ownership route
// registration this sweep tests; removing or changing the gate fails the build
// instead of silently losing coverage.
//
// What this does NOT verify: runtime enforcement (it is a source-text anchor).
func TestSecretTransferOwnershipRouterGatePresent(t *testing.T) {
	src, err := os.ReadFile("../../server/http/router.go")
	if err != nil {
		t.Fatalf("cannot read server/http/router.go: %v", err)
	}
	anchor := `r.With(customMiddleware.RequireScopedSecretPermission(permSecretsWrite, "id", core.SecretActionTransferOwner)).Post("/{id}/transfer-ownership", secretHandler.TransferOwnership)`
	if n := strings.Count(string(src), anchor); n != 1 {
		t.Errorf("transfer-ownership router gate anchor found %d times (want 1): %q", n, anchor)
	}
}
