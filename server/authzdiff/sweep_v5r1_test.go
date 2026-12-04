package authzdiff

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// The V5R1 strict check is a deterministic, env-free sweep over the V5R1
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
// It is one top-level test per op (TestV5r1StrictSweep_*), not one test with a
// subtest per op: the CI authzdiff legs are sharded by top-level test name
// (scripts/ci-test-legs.sh, weighted_run_filter), so a single TestV5r1StrictSweep
// was one indivisible 8 minute unit (-race, 4050 cases) that sat on top of
// TestResguardAuthz* in authzdiff-2 and pushed it to the leg timeout. A name
// prefix still selects them all: `-run TestV5r1StrictSweep`.
// TestV5r1StrictSweep itself runs no cases; it proves the split drops none.
//
// What this check does NOT verify: see ops_v5r1_test.go (recovery path, new-owner
// ceiling as a separate decision, persistence, project B, gRPC).

// v5r1SweepTests maps each top-level sweep test to the one V5R1 op it drives.
// TestV5r1StrictSweep fails if an op of v5r1Ops() is missing here or in two rows,
// or if a row has no test function of that name.
var v5r1SweepTests = map[string]string{
	"TestV5r1StrictSweep_TransferOwnership":    "secret.transfer_ownership",
	"TestV5r1StrictSweep_Render":               "secret.render",
	"TestV5r1StrictSweep_SecretAccessApprove":  "secretaccess.approve",
	"TestV5r1StrictSweep_SecretAccessReject":   "secretaccess.reject",
	"TestV5r1StrictSweep_SecretAccessWithdraw": "secretaccess.withdraw",
	"TestV5r1StrictSweep_SecretAccessCreate":   "secretaccess.create",
	"TestV5r1StrictSweep_DynamicIssue":         "dynamic.issue",
	"TestV5r1StrictSweep_ConnectReadSecret":    "connect.read_secret",
}

func TestV5r1StrictSweep_TransferOwnership(t *testing.T)    { runV5r1Sweep(t) }
func TestV5r1StrictSweep_Render(t *testing.T)               { runV5r1Sweep(t) }
func TestV5r1StrictSweep_SecretAccessApprove(t *testing.T)  { runV5r1Sweep(t) }
func TestV5r1StrictSweep_SecretAccessReject(t *testing.T)   { runV5r1Sweep(t) }
func TestV5r1StrictSweep_SecretAccessWithdraw(t *testing.T) { runV5r1Sweep(t) }
func TestV5r1StrictSweep_SecretAccessCreate(t *testing.T)   { runV5r1Sweep(t) }
func TestV5r1StrictSweep_DynamicIssue(t *testing.T)         { runV5r1Sweep(t) }
func TestV5r1StrictSweep_ConnectReadSecret(t *testing.T)    { runV5r1Sweep(t) }

// runV5r1Sweep drives every case of the op that the calling test (by its name)
// owns in v5r1SweepTests.
func runV5r1Sweep(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("V5R1 strict check drives real core+REST legs; skipped under -short")
	}
	opName, ok := v5r1SweepTests[t.Name()]
	if !ok {
		t.Fatalf("%s has no row in v5r1SweepTests", t.Name())
	}
	tally := &sweepTally{disBuckets: map[string]int{}, gapBuckets: map[string]int{}}
	found := false
	for _, spec := range withDerived(t, ops()) {
		if spec.name != opName {
			continue
		}
		found = true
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
	if !found {
		t.Fatalf("op %q of %s is not in ops()", opName, t.Name())
	}
	t.Logf("V5R1 check %s: %d cases, %d with an O1/O2 class, %d uncalibrated", opName, tally.n, tally.dis, tally.uncalibrated)
	t.Logf("partition of O1/O2 cases: %v", tally.disBuckets)
	t.Logf("partition of mapping-gap-only cases: %v", tally.gapBuckets)
	if tally.uncalibrated > 0 {
		t.Errorf("%d uncalibrated V5R1 cases: the admin positive control was not allowed — fix the op binding or the fixture", tally.uncalibrated)
	}
	if tally.disBuckets["unexplained"] > 0 || tally.gapBuckets["unexplained"] > 0 {
		t.Errorf("unexplained V5R1 cases present: a disagreement or mapping gap no known waiver absorbs")
	}
	if tally.n < 1 {
		t.Errorf("only %d cases ran — too few (bug in op list or target selection)", tally.n)
	}
}

// TestV5r1StrictSweep is the completeness proof for the split sweep: every op of
// v5r1Ops() is owned by exactly one TestV5r1StrictSweep_* test and every row of
// v5r1SweepTests has a test function in this file, so no case can fall out of CI
// when an op is added or a test is renamed. It runs no cases itself (the
// TestV5r1StrictSweep_* tests do, each one op), so it needs no -short skip.
func TestV5r1StrictSweep(t *testing.T) {
	owners := map[string][]string{}
	for test, op := range v5r1SweepTests {
		owners[op] = append(owners[op], test)
	}
	for _, s := range v5r1Ops() {
		switch got := owners[s.name]; len(got) {
		case 1:
		case 0:
			t.Errorf("V5R1 op %q is driven by no TestV5r1StrictSweep_* test: add a row to v5r1SweepTests and a test function", s.name)
		default:
			sort.Strings(got)
			t.Errorf("V5R1 op %q is driven by several tests %v: one op, one test", s.name, got)
		}
		delete(owners, s.name)
	}
	for op, tests := range owners {
		t.Errorf("v5r1SweepTests drives %q (%v), which is not a V5R1 op", op, tests)
	}

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sweep_v5r1_test.go", nil, 0)
	if err != nil {
		t.Fatalf("cannot parse sweep_v5r1_test.go: %v", err)
	}
	declared := map[string]bool{}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "TestV5r1StrictSweep_") {
			declared[fn.Name.Name] = true
		}
	}
	for test := range v5r1SweepTests {
		if !declared[test] {
			t.Errorf("v5r1SweepTests row %q has no test function in sweep_v5r1_test.go: its op would never run", test)
		}
		delete(declared, test)
	}
	for test := range declared {
		t.Errorf("%s has no row in v5r1SweepTests: it fails at run time", test)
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
