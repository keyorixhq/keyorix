package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// AUTHN-LINEAGE-TAILS-2 item 3: every path that takes a machine identity out of
// the active state also revokes the peer tokens its credentials issued.
//
// Suspending or revoking an identity stops its own credentials; a token one of
// them minted for a peer machine (F-042-1 lineage) lives on the peer and keeps
// authenticating with the peer's roles unless the disabling transaction sweeps
// it (revokeTokensIssuedByMachineOn). TransitionMachineIdentity got the sweep in
// AUTHN-LINEAGE-TAILS-1; DeleteProject's cascade suspension did not, and a peer
// token outlived its project-deleted issuer (TestDeleteProject_RevokesPeer
// TokensIssuedBySuspendedIdentities). This guard makes the population complete:
// every core family function that writes a machine identity's state is found
// here and classified in machineStateWriters. A "sweep" entry must itself call
// revokeTokensIssuedByMachineOn (checked here); "via" and "never" need a reason.
// A new disabling path is red until it sweeps or is explained.
//
// What counts as "writes a machine identity's state" (the shapes recognised):
//   - a call to a method named TransitionMachineIdentityState,
//     SuspendMachineIdentitiesForDeletedProject or UpdateMachineIdentity (any
//     receiver);
//   - a call to core's own transitionMachineInTx.
//
// Function literals count toward their enclosing declaration (the writes run
// inside transaction closures). Blind spots: a write through a raw gorm handle
// or a storage method of another name, and a writer outside the core family
// (coreFamilySources). ReactivateMachineIdentitiesForRestoredProject is not a
// shape: it only re-activates, and peer tokens are never un-revoked.

// machineStateWriters classifies every discovered writer, keyed "file.go:Func".
// "sweep": the function disables identities and calls revokeTokensIssuedByMachineOn.
// "via:<reason>": a helper reached only through classified functions.
// "never:<reason>": the write never takes an identity out of the active state.
var machineStateWriters = map[string]string{
	"machine_identities.go:TransitionMachineIdentity": "sweep",
	"catalog.go:DeleteProject":                        "sweep",

	"machine_identities.go:transitionMachineInTx": "via:the body of TransitionMachineIdentity; the caller picks the state and sweeps",

	"machine_identities.go:ClassifyMachineIdentity": "never:rewrites the classification under the state it observed (conditional on that state, unchanged)",
}

// machineStateWriteMethods are the storage methods whose call writes an identity's state.
var machineStateWriteMethods = map[string]bool{
	"TransitionMachineIdentityState": true, "SuspendMachineIdentitiesForDeletedProject": true, "UpdateMachineIdentity": true,
}

const machineLineageSweep = "revokeTokensIssuedByMachineOn"

// machineStateWriterSites returns "rel:Func" -> whether the function also calls
// the lineage sweep, for every function in files that writes a machine state.
func machineStateWriterSites(t testing.TB, files []string, rel func(string) string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, path := range files {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if writes, sweeps := machineStateWrite(fd); writes {
				out[rel(path)+":"+fd.Name.Name] = sweeps
			}
		}
	}
	return out
}

func machineStateWrite(fd *ast.FuncDecl) (writes, sweeps bool) {
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch name := sel.Sel.Name; {
		case machineStateWriteMethods[name], name == "transitionMachineInTx":
			writes = true
		case name == machineLineageSweep:
			sweeps = true
		}
		return true
	})
	return writes, sweeps
}

// TestMachineDisablingPaths_EveryStateWriterSweepsLineage: every core family
// function that writes a machine identity's state is in machineStateWriters,
// every "sweep" entry calls revokeTokensIssuedByMachineOn, and every entry is
// still a writer.
func TestMachineDisablingPaths_EveryStateWriterSweepsLineage(t *testing.T) {
	g := guardrules.Rollout(t)
	sites := machineStateWriterSites(t, coreFamilySources(t), srcpath.CoreFamilyRel)
	if len(sites) < 3 {
		t.Fatalf("found only %d machine-state writers in the core family (want at least the 3 known ones): the scan is broken", len(sites))
	}
	keys := make([]string, 0, len(sites))
	for k := range sites {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, s := range keys {
		class, ok := machineStateWriters[s]
		if !ok {
			g.Errorf("%s writes a machine identity's state and is not classified in machineStateWriters: "+
				"if it can suspend or revoke an identity, call %s in the same transaction (the peer tokens its credentials issued "+
				"must stop with it) and classify it \"sweep\"; otherwise classify it \"via:\" or \"never:\" with the reason", s, machineLineageSweep)
			continue
		}
		kind, arg, _ := strings.Cut(class, ":")
		switch kind {
		case "sweep":
			if !sites[s] {
				g.Errorf("%s suspends or revokes machine identities but does not call %s: a peer token one of their credentials "+
					"issued keeps authenticating (AUTHN-LINEAGE-TAILS-2)", s, machineLineageSweep)
			}
		case "never", "via":
			if strings.TrimSpace(arg) == "" {
				g.Errorf("%s is classified %q with no reason", s, class)
			}
		default:
			g.Errorf("%s: unknown class %q (sweep, never: or via:)", s, class)
		}
	}
	for k := range machineStateWriters {
		if _, ok := sites[k]; !ok {
			g.Errorf("machineStateWriters lists %s, which no longer writes a machine identity's state (or was renamed): remove or re-key the entry", k)
		}
	}
}

// TestMachineDisablingPaths_ScanCalibration: the scan finds a planted writer in
// every recognised shape, inside a closure too, tells a sweeping one from one
// that does not, and spares a function that only reads.
func TestMachineDisablingPaths_ScanCalibration(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": `package core

func (c *KeyorixCore) CascadeNoSweep(ctx context.Context, id uint) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		_, err := tx.SuspendMachineIdentitiesForDeletedProject(ctx, id)
		return err
	})
}

func (c *KeyorixCore) CascadeSweeps(ctx context.Context, tx storage.Storage, id uint) error {
	if _, err := tx.SuspendMachineIdentitiesForDeletedProject(ctx, id); err != nil {
		return err
	}
	_, err := c.revokeTokensIssuedByMachineOn(ctx, tx, nil, 0, id, "x")
	return err
}

func (c *KeyorixCore) Transition(ctx context.Context, tx storage.Storage, m *models.MachineIdentity) {
	_, _ = tx.TransitionMachineIdentityState(ctx, m, "active")
}

func (c *KeyorixCore) Helper(ctx context.Context, tx storage.Storage) {
	_, _ = c.transitionMachineInTx(ctx, tx, 1, 2, "revoked", time.Time{})
}

func (c *KeyorixCore) Save(ctx context.Context, m *models.MachineIdentity) {
	_ = c.storage.UpdateMachineIdentity(ctx, m)
}

func (c *KeyorixCore) Reader(ctx context.Context, id uint) {
	_, _ = c.storage.GetMachineIdentity(ctx, id)
}
`})
	got := machineStateWriterSites(t, []string{filepath.Join(root, "planted.go")}, filepath.Base)
	want := map[string]bool{
		"planted.go:CascadeNoSweep": false,
		"planted.go:CascadeSweeps":  true,
		"planted.go:Transition":     false,
		"planted.go:Helper":         false,
		"planted.go:Save":           false,
	}
	if len(got) != len(want) {
		t.Fatalf("scan found %v, want %v", got, want)
	}
	for k, v := range want {
		if s, ok := got[k]; !ok || s != v {
			t.Errorf("%s: found=%v sweeps=%v, want found sweeps=%v", k, ok, s, v)
		}
	}
}
