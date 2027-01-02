package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// ACCOUNT-STATE-TAILS-1 (ADR-139, INV-CORE-grant-rechecks-actor-in-tx; review of
// #6341 F2). requireActorActive / requireInviterActive read the acting account
// BEFORE a write's transaction. A suspension, deletion or deprovision of the actor
// committing after that read used to let a permitting write commit for an account
// that was already restricted. The fix is requireActorActiveInTx / actorActiveFence
// inside the write's transaction; the first pass fixed 21 sites by hand and missed
// four siblings. This guard stops the class: every internal/core function that
// calls requireActorActive or requireInviterActive must either
//
//   - call requireActorActiveInTx or actorActiveFence itself (no row needed), or
//   - be classified in actorLivenessClasses with one of:
//   - "delegates:<fn>[,<fn>...]": its write runs in the named functions; the guard
//     checks that the body calls each of them and that each calls the fence
//     itself (or is itself a delegates row whose functions do);
//   - "restricting:<reason>": the write only takes access away (revoke, reject,
//     delete, suspend), which ADR-139 lets win anyway;
//   - "no-grant:<reason>": the write confers no access on anyone (a secret's value,
//     tags or description, the actor's own MFA, a read);
//   - "post-commit-checked:<reason>": what it issues is re-checked against the
//     account at use (step-up grants, userStillActiveForGrant).
//
// A row on a function that is fenced in its own body, or that no longer calls the
// pre-transaction read, is stale and red. Function literals count toward their
// enclosing declaration. Rows are keyed "file.go:Func" (methods by their name).
//
// What it does NOT check: whether the fence call is in the same transaction as
// the write (only that the function or its named delegate calls it somewhere);
// whether a restricting:/no-grant:/post-commit-checked: reason is true (that is
// what review of the row is for); a write that reads the actor in another way
// than the two helpers; files outside package core; the callers of a function
// whose pre-read sits in a shared helper (loadSecretAccessRequestForResolver is
// classified at the helper, so its approving caller is pinned by the race test,
// not by this guard).
var actorLivenessClasses = map[string]string{}

var actorLivenessClassReg = mapRegistry[string]{table: actorLivenessClasses, label: "actorLivenessClasses"}

// registerActorLivenessClass adds one row. Rows live in
// actor_liveness_class_entry_<source file>_test.go, one file per internal/core
// source file, so a PR adding a caller in that file edits only its own entry file.
func registerActorLivenessClass(key, class string) {
	actorLivenessClassReg.add(key, class)
}

// actorLivenessPreReads are the pre-transaction liveness reads; actorLivenessFences
// the in-transaction re-checks.
var (
	actorLivenessPreReads = []string{"requireActorActive", "requireInviterActive"}
	actorLivenessFences   = []string{"requireActorActiveInTx", "actorActiveFence"}
)

// actorLivenessFunc is what the scan learns about one function declaration.
type actorLivenessFunc struct {
	Site    string   // "file.go:Func"
	Name    string   // Func
	PreRead bool     // calls requireActorActive / requireInviterActive
	Fenced  bool     // calls requireActorActiveInTx / actorActiveFence
	Callees []string // every called name (identifier or selector), sorted, unique
}

// actorLivenessScan parses the files and returns every function declaration of
// package core (the helpers themselves excluded).
func actorLivenessScan(t testing.TB, files []string, rel func(string) string) []actorLivenessFunc {
	t.Helper()
	var out []actorLivenessFunc
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		if f.Name.Name != "core" {
			continue
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if slices.Contains(actorLivenessPreReads, name) || slices.Contains(actorLivenessFences, name) {
				continue
			}
			fn := actorLivenessFunc{Site: rel(path) + ":" + name, Name: name}
			seen := map[string]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var callee string
				switch v := call.Fun.(type) {
				case *ast.Ident:
					callee = v.Name
				case *ast.SelectorExpr:
					callee = v.Sel.Name
				default:
					return true
				}
				if slices.Contains(actorLivenessPreReads, callee) {
					fn.PreRead = true
				}
				if slices.Contains(actorLivenessFences, callee) {
					fn.Fenced = true
				}
				if !seen[callee] {
					seen[callee] = true
					fn.Callees = append(fn.Callees, callee)
				}
				return true
			})
			slices.Sort(fn.Callees)
			out = append(out, fn)
		}
	}
	return out
}

// actorLivenessFindings is the guard's decision over the scanned functions and
// the registry.
func actorLivenessFindings(funcs []actorLivenessFunc, registry map[string]string) []string {
	var out []string
	byName := map[string][]actorLivenessFunc{}
	sites := map[string]actorLivenessFunc{}
	for _, f := range funcs {
		byName[f.Name] = append(byName[f.Name], f)
		sites[f.Site] = f
	}
	// fenced reports whether a function of that name calls the fence itself, or is a
	// delegates row whose every named function is fenced (cycle-safe).
	var fenced func(name string, visiting map[string]bool) bool
	fenced = func(name string, visiting map[string]bool) bool {
		if visiting[name] {
			return false
		}
		visiting[name] = true
		defer delete(visiting, name)
		for _, f := range byName[name] {
			if f.Fenced {
				return true
			}
			if kind, detail, _ := strings.Cut(registry[f.Site], ":"); kind == "delegates" {
				all := detail != ""
				for d := range strings.SplitSeq(detail, ",") {
					if !slices.Contains(f.Callees, strings.TrimSpace(d)) || !fenced(strings.TrimSpace(d), visiting) {
						all = false
					}
				}
				if all {
					return true
				}
			}
		}
		return false
	}
	for _, f := range funcs {
		if !f.PreRead {
			continue
		}
		class, ok := registry[f.Site]
		if f.Fenced {
			if ok {
				out = append(out, "actorLivenessClasses lists "+f.Site+", which calls the in-transaction re-check itself: remove the row")
			}
			continue
		}
		if !ok {
			out = append(out, f.Site+" reads the acting account before its transaction (requireActorActive/requireInviterActive) and never "+
				"re-checks it inside (requireActorActiveInTx/actorActiveFence), and it is not in actorLivenessClasses: if the write grants "+
				"anything, add requireActorActiveInTx last in its transaction (ADR-139); otherwise register it as delegates:<fn>, "+
				"restricting:<why>, no-grant:<why> or post-commit-checked:<why>")
			continue
		}
		kind, detail, _ := strings.Cut(class, ":")
		if strings.TrimSpace(detail) == "" {
			out = append(out, f.Site+" is classified with no reason")
			continue
		}
		switch kind {
		case "delegates":
			for d := range strings.SplitSeq(detail, ",") {
				d = strings.TrimSpace(d)
				switch {
				case !slices.Contains(f.Callees, d):
					out = append(out, f.Site+" is classified delegates:"+d+" but does not call "+d)
				case !fenced(d, map[string]bool{}):
					out = append(out, f.Site+" is classified delegates:"+d+" but "+d+" does not call requireActorActiveInTx/actorActiveFence")
				}
			}
		case "restricting", "no-grant", "post-commit-checked":
		default:
			out = append(out, f.Site+": unknown class "+class+" (delegates:, restricting:, no-grant: or post-commit-checked:)")
		}
	}
	for k, class := range registry {
		f, ok := sites[k]
		if ok && f.PreRead {
			continue
		}
		// A delegate target may carry its own delegates row (a chain) without a
		// pre-read of its own.
		if ok && strings.HasPrefix(class, "delegates:") {
			continue
		}
		out = append(out, "actorLivenessClasses lists "+k+", which no longer calls requireActorActive/requireInviterActive (or was renamed): remove or re-key the row")
	}
	slices.Sort(out)
	return out
}

// TestActorLiveness_EveryPreReadIsFencedOrClassified: every internal/core function
// that reads the acting account before its transaction re-checks it inside, or is
// classified with a class its body supports; every row is still such a function.
func TestActorLiveness_EveryPreReadIsFencedOrClassified(t *testing.T) {
	g := guardrules.Rollout(t)
	funcs := actorLivenessScan(t, coreFamilySources(t), srcpath.CoreFamilyRel)
	var pre, fencedN int
	for _, f := range funcs {
		if f.PreRead {
			pre++
			if f.Fenced {
				fencedN++
			}
		}
	}
	t.Logf("%d pre-read functions, %d fenced in their own body", pre, fencedN)
	if pre < 40 || fencedN < 15 {
		t.Fatalf("found %d pre-read functions (%d fenced): the scan is broken", pre, fencedN)
	}
	for _, f := range actorLivenessFindings(funcs, actorLivenessClasses) {
		g.Errorf("%s", f)
	}
}

// TestActorLiveness_Calibration: the decision accepts the classified shapes and
// rejects each way the invariant can break.
func TestActorLiveness_Calibration(t *testing.T) {
	type in struct {
		funcs []actorLivenessFunc
		reg   map[string]string
	}
	fencedSite := actorLivenessFunc{Site: "fixtureA:Grant", Name: "Grant", PreRead: true, Fenced: true}
	deleg := actorLivenessFunc{Site: "fixtureB:SetRoles", Name: "SetRoles", PreRead: true, Callees: []string{"replaceRoles"}}
	target := actorLivenessFunc{Site: "fixtureB:replaceRoles", Name: "replaceRoles", Fenced: true}
	revoke := actorLivenessFunc{Site: "fixtureC:Revoke", Name: "Revoke", PreRead: true}
	reg := map[string]string{"fixtureB:SetRoles": "delegates:replaceRoles", "fixtureC:Revoke": "restricting:takes a grant away"}
	clean := []actorLivenessFunc{fencedSite, deleg, target, revoke}
	guardrules.Calibrate(t, func(i in) []string { return actorLivenessFindings(i.funcs, i.reg) },
		guardrules.Clean("fenced, delegating and restricting functions", in{clean, reg}),
		guardrules.Mutant("a new unfenced grant (the F1 shape)", in{
			append(slices.Clone(clean), actorLivenessFunc{Site: "fixtureD:RestoreGroup", Name: "RestoreGroup", PreRead: true}), reg,
		}, "fixtureD:RestoreGroup reads the acting account before its transaction"),
		guardrules.Mutant("delegate target lost its fence", in{
			[]actorLivenessFunc{fencedSite, deleg, {Site: "fixtureB:replaceRoles", Name: "replaceRoles"}, revoke}, reg,
		}, "but replaceRoles does not call requireActorActiveInTx"),
		guardrules.Mutant("delegating function no longer calls its delegate", in{
			[]actorLivenessFunc{fencedSite, {Site: "fixtureB:SetRoles", Name: "SetRoles", PreRead: true}, target, revoke}, reg,
		}, "but does not call replaceRoles"),
		guardrules.Mutant("row on a function fenced in its own body", in{
			clean, map[string]string{"fixtureA:Grant": "no-grant:x", "fixtureB:SetRoles": "delegates:replaceRoles", "fixtureC:Revoke": "restricting:x"},
		}, "calls the in-transaction re-check itself"),
		guardrules.Mutant("stale row", in{
			[]actorLivenessFunc{fencedSite, deleg, target}, reg,
		}, "fixtureC:Revoke, which no longer calls requireActorActive"),
		guardrules.Mutant("row with no reason", in{
			clean, map[string]string{"fixtureB:SetRoles": "delegates:replaceRoles", "fixtureC:Revoke": "restricting:"},
		}, "with no reason"),
		guardrules.Mutant("unknown class", in{
			clean, map[string]string{"fixtureB:SetRoles": "delegates:replaceRoles", "fixtureC:Revoke": "trusted:x"},
		}, "unknown class"),
	)
}

// TestActorLiveness_ScanFixture: the scan sees a pre-read, the fence (direct, as a
// fence-chain value, inside a function literal) and the callees of a delegating
// function, and only in package core.
func TestActorLiveness_ScanFixture(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"planted.go": `package core

func (c *KeyorixCore) Unfenced(ctx context.Context, actorID uint) error {
	if err := c.requireActorActive(ctx, actorID); err != nil {
		return err
	}
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error { return tx.Write(ctx) })
}

func (c *KeyorixCore) InLiteral(ctx context.Context, actorID uint) error {
	if err := c.requireInviterActive(ctx, actorID); err != nil {
		return err
	}
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return requireActorActiveInTx(ctx, tx, actorID)
	})
}

func (c *KeyorixCore) Chain(ctx context.Context, actorID uint) error {
	if err := c.requireActorActive(ctx, actorID); err != nil {
		return err
	}
	return c.grant(ctx, chainTxFences(actorActiveFence(actorID)))
}

func (c *KeyorixCore) Delegating(ctx context.Context, actorID uint) error {
	if err := c.requireActorActive(ctx, actorID); err != nil {
		return err
	}
	return c.replaceRoles(ctx)
}

func (c *KeyorixCore) requireActorActive(ctx context.Context, actorID uint) error { return nil }
`,
		"other.go": `package coreother

func (c *X) NotCore(ctx context.Context) error { return c.requireActorActive(ctx, 1) }
`,
	})
	got := actorLivenessScan(t, []string{root + "/planted.go", root + "/other.go"}, func(p string) string { return p[len(root)+1:] })
	type row struct {
		site            string
		preRead, fenced bool
	}
	var rows []row
	for _, f := range got {
		rows = append(rows, row{f.Site, f.PreRead, f.Fenced})
	}
	want := []row{
		{"planted.go:Unfenced", true, false},
		{"planted.go:InLiteral", true, true},
		{"planted.go:Chain", true, true},
		{"planted.go:Delegating", true, false},
	}
	if !slices.Equal(rows, want) {
		t.Fatalf("scan = %+v, want %+v", rows, want)
	}
	if !slices.Contains(got[3].Callees, "replaceRoles") {
		t.Fatalf("Delegating callees = %v, want replaceRoles among them", got[3].Callees)
	}
	findings := actorLivenessFindings(got, map[string]string{})
	if len(findings) != 2 || !strings.HasPrefix(findings[0], "planted.go:Delegating reads") || !strings.HasPrefix(findings[1], "planted.go:Unfenced reads") {
		t.Fatalf("findings = %q, want the two unfenced functions", findings)
	}
}
