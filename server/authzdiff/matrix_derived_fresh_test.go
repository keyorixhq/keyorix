package authzdiff

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestMatrixIsCurrent: matrix.json and MATRIX.md are exactly what
// devtools/authzmatrix derives from the code as it is now. TestMatrixKeysAreCurrent
// checks only the key set, so the derived columns (core entry points, guard
// reach, core_refusal class) used to go stale unnoticed: a stale core_refusal of
// "none" made TestCoreRefusesSuspendedActor skip an operation whose core had since
// gained a typed refusal, and two such operations (RequestProjectAccess,
// GrantSecretACL) let a suspended account through core unnoticed. coreEnforced,
// and with it every core-leg guard, is derived from this file.
//
// On failure, regenerate and commit both files:
//
//	go run ./devtools/authzmatrix -md server/authzdiff/MATRIX.md -json server/authzdiff/matrix.json
//
// Not run with -short (it type-checks the module, about 15 s).
//
// The derivation is a pure function of the tree (12 of 12 runs byte-identical,
// also under GOMAXPROCS 1..3), so a failure here is real staleness, not a flake:
// a change to a handler, to internal/core or to the route inventory altered a
// derived column and the two files were not regenerated. The test-suite legs are
// skipped on PRs, but the docs-guards job runs this test on a PR that touches one
// of its inputs (scripts/ci/guard-inputs.d/server__authzdiff__matrix_derived_fresh_test.go.tsv);
// the merge queue runs it for every entry, so a missed regeneration the row does
// not cover still shows first as a queue failure, and every entry stacked behind
// the stale one inherits it. The message below therefore names
// the operations and core rows that differ, not only the first differing lines.
func TestMatrixIsCurrent(t *testing.T) {
	if testing.Short() {
		t.Skip("derives the matrix from the whole module; skipped with -short")
	}
	dir := t.TempDir()
	files := map[string]string{
		"matrix.json": filepath.Join(dir, "matrix.json"),
		"MATRIX.md":   filepath.Join(dir, "MATRIX.md"),
	}
	cmd := exec.Command("go", "run", "./devtools/authzmatrix", "-md", files["MATRIX.md"], "-json", files["matrix.json"])
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("regenerating the matrix: %v\n%s", err, out)
	}
	for name, generated := range files {
		got, err := os.ReadFile(generated)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(got) == string(want) {
			continue
		}
		t.Errorf("%s", staleMessage(name, string(want), string(got)))
	}
}

// matrixRegenCmd is the command that rewrites both derived files, run from the
// repository root.
const matrixRegenCmd = "go run ./devtools/authzmatrix -md server/authzdiff/MATRIX.md -json server/authzdiff/matrix.json"

// staleMessage is the failure text for one stale file: which file, what to run,
// which operations or core rows changed (matrix.json only; MATRIX.md is rendered
// from the same data), and the first differing lines for anything else.
func staleMessage(name, committed, generated string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "server/authzdiff/%s is stale: it no longer matches what devtools/authzmatrix derives from the code.\n", name)
	fmt.Fprintf(&b, "Regenerate BOTH files from the repository root and commit them:\n\n\t%s\n\n", matrixRegenCmd)
	if changed := changedEntries(committed, generated); len(changed) > 0 {
		b.WriteString("Entries that differ (committed -> generated):\n")
		for _, c := range changed {
			b.WriteString("  " + c + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("First differing lines:\n" + firstDiffLines(committed, generated, 6))
	return b.String()
}

// changedEntries decodes two matrix.json documents and lists, per operation key
// ("ops") and per core entry point ("rows"), the fields that differ, with the
// added and removed elements of list fields. A document that is not matrix.json
// (MATRIX.md) or does not decode yields nothing.
func changedEntries(committed, generated string) []string {
	type doc struct {
		Ops  []map[string]any `json:"ops"`
		Rows []map[string]any `json:"rows"`
	}
	var a, b doc
	if json.Unmarshal([]byte(committed), &a) != nil || json.Unmarshal([]byte(generated), &b) != nil {
		return nil
	}
	var out []string
	out = append(out, diffEntries("op", "key", a.Ops, b.Ops)...)
	out = append(out, diffEntries("core row", "core", a.Rows, b.Rows)...)
	return out
}

func diffEntries(kind, idField string, committed, generated []map[string]any) []string {
	index := func(es []map[string]any) map[string]map[string]any {
		m := map[string]map[string]any{}
		for _, e := range es {
			id, _ := e[idField].(string)
			m[id] = e
		}
		return m
	}
	ci, gi := index(committed), index(generated)
	ids := map[string]bool{}
	for id := range ci {
		ids[id] = true
	}
	for id := range gi {
		ids[id] = true
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	slices.Sort(sorted)

	var out []string
	for _, id := range sorted {
		c, cok := ci[id]
		g, gok := gi[id]
		switch {
		case !cok:
			out = append(out, fmt.Sprintf("%s %q: new in the generated matrix, missing from the committed one", kind, id))
			continue
		case !gok:
			out = append(out, fmt.Sprintf("%s %q: in the committed matrix, no longer derived", kind, id))
			continue
		}
		fields := map[string]bool{}
		for f := range c {
			fields[f] = true
		}
		for f := range g {
			fields[f] = true
		}
		names := make([]string, 0, len(fields))
		for f := range fields {
			names = append(names, f)
		}
		slices.Sort(names)
		for _, f := range names {
			if reflect.DeepEqual(c[f], g[f]) {
				continue
			}
			out = append(out, fmt.Sprintf("%s %q field %s: %s", kind, id, f, describeChange(c[f], g[f])))
		}
	}
	return out
}

// describeChange renders a field change: added/removed elements for lists, the
// two values otherwise.
func describeChange(committed, generated any) string {
	cl, cok := committed.([]any)
	gl, gok := generated.([]any)
	if (cok || committed == nil) && (gok || generated == nil) {
		has := func(l []any, v any) bool {
			for _, x := range l {
				if reflect.DeepEqual(x, v) {
					return true
				}
			}
			return false
		}
		var parts []string
		for _, v := range cl {
			if !has(gl, v) {
				parts = append(parts, fmt.Sprintf("-%v", v))
			}
		}
		for _, v := range gl {
			if !has(cl, v) {
				parts = append(parts, fmt.Sprintf("+%v", v))
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, " ")
		}
		return "same elements, different order"
	}
	return fmt.Sprintf("%v -> %v", committed, generated)
}

// firstDiffLines lists up to max lines that differ between committed and
// generated, line by line (both files are line-stable across a regeneration).
func firstDiffLines(committed, generated string, max int) string {
	a, b := strings.Split(committed, "\n"), strings.Split(generated, "\n")
	var out []string
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			out = append(out, "  committed: "+x, "  generated: "+y)
			if len(out) >= 2*max {
				break
			}
		}
	}
	return strings.Join(out, "\n")
}
