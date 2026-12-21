package accessplan

// FuzzVaultPolicyDiff is the real-server differential (VAULTDIFF-1). It needs a throwaway
// Vault/OpenBao server (VAULT_ADDR, VAULT_TOKEN: docs/fuzzing/vault-diff-runbook.md) and SKIPS
// without one. Each input is decoded by the structured generator into a policy set and probe
// paths; the target fails only on WIDENS (a migrated grant covers a path/permission the server's
// sys/capabilities does not allow). NARROWS is counted and logged, never a failure.
//
// Oracles (what each does NOT verify): see vaultdiff_test.go. Additionally: a server answer is
// trusted as given (no second opinion), one server version at a time, and the run's coverage of
// the policy space is the generator's vocabulary, not Vault's whole grammar.
//
// VAULTDIFF_REF=local swaps the server for the in-repo evaluator: a harness smoke test only, it
// proves nothing about Vault.

import (
	"os"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/vaultdiff"
)

// vaultdiffSeedBytes are the registry-independent hand cases of the existing accessplan tests
// (scope_widening_test.go, policies_test.go deny/overlap cases, policy_edge_test.go), written as
// generator records: they are not read from any crash registry.
func vaultdiffSeedBytes() [][]byte {
	const (
		rd, cr, up, del, ls, sudo, deny = 1, 2, 4, 8, 16, 32, 64
		dataM, kv1M                     = 0, 1
		tA, tB                          = 0, 1
		dev, prod                       = 0, 1
		db, api                         = 0, 2
	)
	r := func(np bool, shape vaultdiff.Shape, m, p, e, n, caps byte) vaultdiff.Rec {
		return vaultdiff.Rec{NewPolicy: np, Shape: shape, Mount: m, Project: p, Env: e, Name: n, Caps: caps}
	}
	sets := [][]vaultdiff.Rec{
		// TestScopeWidening_ExactCoverageStillMigrates: environment glob, read+list.
		{r(true, vaultdiff.ShapeEnvGlob, dataM, tA, prod, 0, rd|ls)},
		// TestScopeWidening_DefaultConventionExactSecretPath: an exact path is narrower than its environment.
		{r(true, vaultdiff.ShapeExact, dataM, tA, prod, db, rd|ls)},
		// TestScopeWidening_DefaultConventionSubtreeGlob / ProjectGlob.
		{r(true, vaultdiff.ShapeProjectGlob, dataM, tA, 0, 0, rd)},
		// kv1 environment glob.
		{r(true, vaultdiff.ShapeEnvGlob, kv1M, tB, prod, 0, rd|ls)},
		// Deny on one secret under an allowed environment glob (deny-overlap, same policy).
		{r(true, vaultdiff.ShapeEnvGlob, dataM, tA, prod, 0, rd), r(false, vaultdiff.ShapeExact, dataM, tA, prod, db, deny)},
		// Deny in a second policy of the same role.
		{r(true, vaultdiff.ShapeEnvGlob, dataM, tA, prod, 0, rd|cr|up), r(true, vaultdiff.ShapePartialGlob, dataM, tA, prod, db, deny)},
		// A deny with a "+" segment over an allow.
		{r(true, vaultdiff.ShapeProjectGlob, dataM, tA, 0, 0, rd), r(false, vaultdiff.ShapePlusEnvGlob, dataM, tA, 0, 0, deny)},
		// Sudo and write/delete mapping.
		{r(true, vaultdiff.ShapeEnvGlob, dataM, tA, dev, 0, rd|sudo), r(false, vaultdiff.ShapeEnvGlob, kv1M, tB, prod, 0, cr|up|del)},
		// Templated allow (policy_edge_test.go) next to a literal one.
		{r(true, vaultdiff.ShapeTemplated, dataM, tA, 0, 0, rd), r(false, vaultdiff.ShapeEnvGlob, dataM, tA, dev, 0, rd)},
		// A more specific stanza with fewer capabilities under an allow glob (shadowing).
		{r(true, vaultdiff.ShapeProjectGlob, dataM, tA, 0, 0, rd), r(false, vaultdiff.ShapeExact, dataM, tA, prod, api, cr)},
	}
	var out [][]byte
	for _, s := range sets {
		out = append(out, vaultdiff.Encode(s))
	}
	return out
}

func diffReference(t *testing.T) (vaultdiff.Evaluator, bool) {
	t.Helper()
	real, ok, err := vaultdiff.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		return real, true
	}
	if os.Getenv("VAULTDIFF_REF") == "local" {
		t.Log("VAULTDIFF_REF=local: in-repo evaluator, harness smoke only")
		return vaultdiff.Local{}, true
	}
	return nil, false
}

func FuzzVaultPolicyDiff(f *testing.F) {
	if os.Getenv(vaultdiff.EnvAddr) == "" && os.Getenv("VAULTDIFF_REF") != "local" {
		f.Skip(vaultdiff.SkipMessage)
	}
	for _, s := range vaultdiffSeedBytes() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ref, ok := diffReference(t)
		if !ok {
			t.Skip(vaultdiff.SkipMessage)
		}
		ps := vaultdiff.GenPolicies(data)
		if len(ps) == 0 {
			return
		}
		res, err := diffPolicies(t, BuildPolicyItems, ps, vaultdiff.Queries(ps), ref)
		if err != nil {
			t.Fatalf("reference evaluator: %v", err)
		}
		if res.Class != diffWidens {
			return
		}
		if why, explained := explainedWidening(ps, res); explained && os.Getenv("VAULTDIFF_STRICT") != "1" {
			t.Logf("quarantined WIDENS (%s): %v", why, res.Widens[0])
			return
		}
		t.Fatalf("WIDENS: a migrated grant is wider than the reference\n%s\n%v", hclOf(ps), res.Widens)
	})
}

// A real-server run of the seeds only, as a test: the quick first check of the runbook.
func TestVaultDiff_SeedsAgainstReference(t *testing.T) {
	ref, ok := diffReference(t)
	if !ok {
		t.Skip(vaultdiff.SkipMessage)
	}
	for i, s := range vaultdiffSeedBytes() {
		ps := vaultdiff.GenPolicies(s)
		res, err := diffPolicies(t, BuildPolicyItems, ps, vaultdiff.Queries(ps), ref)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("seed %d: %s cells=%d covered=%d skipped=%d narrows=%d widens=%d", i, res.Class, res.Cells, res.Covered, res.Skipped, len(res.Narrows), len(res.Widens))
		if res.Class == diffWidens {
			if _, explained := explainedWidening(ps, res); !explained || os.Getenv("VAULTDIFF_STRICT") == "1" {
				t.Errorf("seed %d WIDENS\n%s\n%v", i, hclOf(ps), res.Widens)
			}
		}
	}
}
