package faultops

// stepup_grant_issuers_guard_test.go — every operation that issues an MFA step-up grant
// and can refuse after the grant write landed has a consumedStepUpGrantRows entry
// (STEPUP-GRANT-GUARD-1, REVIEW-6314-DEEP-1 LOW 4).
//
// Oracle (d) accepts "old or reference state" for an effect-then-error run. For a
// grant-issuing op that is wrong: its error answer is a refusal, and the reference state
// (a live grant) is a proof the caller was told it did not get (#6267). The rule that
// closes this, refusalMustUndoGrant, is derived from consumeFirstExemptions: it covers
// exactly the ops whose entry declares consumedStepUpGrantRows. An issuer WITHOUT such an
// entry is not covered by the rule and nothing said so; this guard says so.
//
// TestStepUpGrantIssuers_EveryIssuerIsDeclared parses the non-test files of the core
// family (go/parser, no regexp), finds every function that calls CreateMFAStepUpGrant
// (a call inside a closure counts for the function that holds it), and requires each to
// appear in grantIssuers: either with the op(s) that reach it, each of which must exist
// in opCatalog and carry a consumedStepUpGrantRows entry, or with the reason the write is
// best-effort (its error is discarded, so the op cannot refuse after the write landed).
// A new issuer fails with the function's name; a listed op whose entry is missing fails
// with the op's name.
//
// What it does NOT check: that the listed op really reaches the function (the mapping is
// a reviewed claim, as is each bestEffort reason); a grant written through a name other
// than CreateMFAStepUpGrant (a new storage method for the same table); that the entry's
// cap or the undo itself is right (TestRefusedGrantOracle_* and the consumedStepUpGrantRows
// calibration do that).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// grantIssuer is one function that writes an MFAStepUpGrant.
type grantIssuer struct {
	// fn is the bare name of the declaring function (method receivers are not part of it).
	fn string
	// ops are the opCatalog keys whose refusal after the write landed must be undone.
	ops []string
	// bestEffort is the reason this write cannot make its op refuse; set instead of ops.
	bestEffort string
}

var grantIssuers = []grantIssuer{
	{fn: "createStepUpGrant", ops: []string{"REST POST /api/v1/auth/mfa/stepup"}},
	{fn: "createReauthGrant", ops: []string{restWebAuthnReauthFinishKey}},
	{
		fn: "FinishWebAuthnLoginPending",
		bestEffort: "the login-time grant is written inside besteffort.Run after the session exists: a refused " +
			"or panicking write is logged and the login still succeeds, so there is no refusal to undo",
	},
	{
		fn: "FinishWebAuthnPasswordlessLoginPending",
		bestEffort: "the login-time grant is written inside besteffort.Run after the session exists: a refused " +
			"or panicking write is logged and the login still succeeds, so there is no refusal to undo",
	},
}

// grantWriters returns, for each function declared in paths that calls CreateMFAStepUpGrant,
// the file it is declared in.
func grantWriters(paths []string) (map[string]string, error) {
	out := map[string]string{}
	for _, p := range paths {
		src, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, src, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "CreateMFAStepUpGrant" {
					out[fd.Name.Name] = p
				}
				return true
			})
		}
	}
	return out, nil
}

// grantIssuerProblems compares the functions found in source with the declared issuers.
// entryFor and opKnown are parameters so the red cases can stand in for the registries.
func grantIssuerProblems(writers map[string]string, issuers []grantIssuer, opKnown func(string) bool, entryFor func(string) *consumeFirstExemption) []string {
	var problems []string
	declared := map[string]bool{}
	for _, is := range issuers {
		declared[is.fn] = true
		if _, found := writers[is.fn]; !found {
			problems = append(problems, "grantIssuers lists "+is.fn+", which no longer calls CreateMFAStepUpGrant: remove the stale row")
		}
		switch {
		case is.bestEffort == "" && len(is.ops) == 0:
			problems = append(problems, "grantIssuers row for "+is.fn+" names neither an op nor a bestEffort reason")
		case is.bestEffort != "" && len(is.ops) > 0:
			problems = append(problems, "grantIssuers row for "+is.fn+" names both ops and a bestEffort reason: a write that can refuse is not best-effort")
		}
		for _, op := range is.ops {
			if !opKnown(op) {
				problems = append(problems, "op "+op+" (issuer "+is.fn+") is not in opCatalog: stale row")
				continue
			}
			if e := entryFor(op); e == nil || e.consumedStepUpGrantRows <= 0 {
				problems = append(problems, "op "+op+" issues a step-up grant through "+is.fn+
					" but has no consumedStepUpGrantRows entry in consumeFirstExemptions: a refusal after the grant landed"+
					" would be accepted as the reference state (refusalMustUndoGrant does not cover it)")
			}
		}
	}
	for fn, file := range writers {
		if !declared[fn] {
			problems = append(problems, "function "+fn+" ("+file+") calls CreateMFAStepUpGrant but is not in grantIssuers: "+
				"add it with the op(s) that reach it and a consumedStepUpGrantRows entry for each, or a bestEffort reason")
		}
	}
	slices.Sort(problems)
	return problems
}

func opCatalogHas(op string) bool {
	for _, o := range opCatalog {
		if o.Key == op {
			return true
		}
	}
	return false
}

func TestStepUpGrantIssuers_EveryIssuerIsDeclared(t *testing.T) {
	files, err := srcpath.CoreFamilyGoFiles()
	if err != nil {
		t.Fatal(err)
	}
	writers, err := grantWriters(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(writers) == 0 {
		t.Fatal("found no function calling CreateMFAStepUpGrant in the core family: the scan lost its subject")
	}
	if p := grantIssuerProblems(writers, grantIssuers, opCatalogHas, consumeFirstExemptionFor); len(p) > 0 {
		t.Errorf("step-up grant issuers out of step with consumeFirstExemptions:\n  %s", strings.Join(p, "\n  "))
	}
}

// fixtureCore writes a one-file stand-in for the core family and returns its path.
func fixtureCore(t *testing.T, src string) []string {
	t.Helper()
	p := t.TempDir() + "/fixture_core.go"
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{p}
}

const fixtureIssuerSrc = `package core

func (c *K) issueFixtureGrant() error {
	return c.storage.WithTransaction(nil, func(tx S) error {
		return tx.CreateMFAStepUpGrant(nil, nil)
	})
}
`

// TestStepUpGrantIssuers_GuardCalibration: green on the declared state, red on a new
// issuer with no declaration, red on a declared op with no entry, red on a stale row.
// The new issuer is a temporary fixture; no production file is edited.
func TestStepUpGrantIssuers_GuardCalibration(t *testing.T) {
	const fixtureOp = "REST POST /fixture/grant"
	known := func(op string) bool { return op == fixtureOp }
	withEntry := func(string) *consumeFirstExemption { return &consumeFirstExemption{consumedStepUpGrantRows: 1} }
	noEntry := func(string) *consumeFirstExemption { return nil }
	zeroEntry := func(string) *consumeFirstExemption { return &consumeFirstExemption{} }

	writers, err := grantWriters(fixtureCore(t, fixtureIssuerSrc))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := writers["issueFixtureGrant"]; !ok {
		t.Fatalf("the scan missed a CreateMFAStepUpGrant call inside a closure: %v", writers)
	}
	declared := []grantIssuer{{fn: "issueFixtureGrant", ops: []string{fixtureOp}}}

	if p := grantIssuerProblems(writers, declared, known, withEntry); len(p) != 0 {
		t.Errorf("green case reported: %v", p)
	}
	if p := grantIssuerProblems(writers, nil, known, withEntry); len(p) != 1 || !strings.Contains(p[0], "issueFixtureGrant") {
		t.Errorf("an issuer missing from grantIssuers must fail naming the function, got %v", p)
	}
	for name, entryFor := range map[string]func(string) *consumeFirstExemption{"no entry": noEntry, "zero cap": zeroEntry} {
		if p := grantIssuerProblems(writers, declared, known, entryFor); len(p) != 1 || !strings.Contains(p[0], fixtureOp) {
			t.Errorf("%s: a grant-issuing op without a consumedStepUpGrantRows entry must fail naming the op, got %v", name, p)
		}
	}
	if p := grantIssuerProblems(writers, declared, func(string) bool { return false }, withEntry); len(p) != 1 || !strings.Contains(p[0], fixtureOp) {
		t.Errorf("an op missing from opCatalog must fail naming the op, got %v", p)
	}
	bothKinds := []grantIssuer{{fn: "issueFixtureGrant", ops: []string{fixtureOp}, bestEffort: "x"}}
	if p := grantIssuerProblems(writers, bothKinds, known, withEntry); len(p) != 1 {
		t.Errorf("a row with both ops and a bestEffort reason must fail, got %v", p)
	}
	stale := append(slices.Clone(declared), grantIssuer{fn: "goneFunc", bestEffort: "x"})
	if p := grantIssuerProblems(writers, stale, known, withEntry); len(p) != 1 || !strings.Contains(p[0], "goneFunc") {
		t.Errorf("a row for a function that no longer writes a grant must fail, got %v", p)
	}
}

// TestStepUpGrantIssuers_RealIssuersFailWithoutTheirEntry removes each real op's entry (by
// lookup, not by editing the table) and requires the real source to be reported naming
// that op: the guard is red on the shape it exists for.
func TestStepUpGrantIssuers_RealIssuersFailWithoutTheirEntry(t *testing.T) {
	files, err := srcpath.CoreFamilyGoFiles()
	if err != nil {
		t.Fatal(err)
	}
	writers, err := grantWriters(files)
	if err != nil {
		t.Fatal(err)
	}
	for _, is := range grantIssuers {
		for _, op := range is.ops {
			hide := func(o string) *consumeFirstExemption {
				if o == op {
					return nil
				}
				return consumeFirstExemptionFor(o)
			}
			p := grantIssuerProblems(writers, grantIssuers, opCatalogHas, hide)
			if len(p) != 1 || !strings.Contains(p[0], op) {
				t.Errorf("without its entry %q must be the one reported, got %v", op, p)
			}
		}
	}
}
