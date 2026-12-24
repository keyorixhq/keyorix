package docsdrift

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// KXSAN-5: the text-safety map.
//
// Every exported string-carrying field of the storage models, the gRPC messages and the
// HTTP response types is listed in docs/textmap.d/fields__*.tsv with the class of text it
// can hold (names, free-text, values, claims, or system when no user-written text reaches
// it). docs/textmap.d/matrix.tsv then states, for each user-text class and each output
// kind, which encoder covers the path and where it is tested.
//
// The guard fails when a field is not classified, a row names a field that no longer
// exists, a class or status is not one of the known words, a matrix cell is missing, or a
// reference path does not exist. It does not decide whether a classification is right:
// that stays a review question. It scans only the directories in textmapScanDirs; a type
// defined elsewhere is not covered, and unexported fields and non-string fields are
// skipped on purpose. Unexported struct types are scanned (the handler response types
// are unexported) and so are anonymous nested structs; a struct type declared inside a
// function body is not seen.

var textmapScanDirs = []string{
	"internal/storage/models",
	"server/http/handlers",
	"server/proto/pb",
}

var (
	textmapFieldClasses  = []string{"names", "free-text", "values", "claims", "system"}
	textmapUserClasses   = []string{"names", "free-text", "values", "claims"}
	textmapOutputClasses = []string{"CLI", "log", "email", "CSV", "HTML", "markdown", "JSON", "header", "MCP"}
	textmapStatuses      = []string{"covered", "partial", "gap", "by-design", "not-applicable"}
)

func textmapIn(set []string, s string) bool {
	return slices.Contains(set, s)
}

func textmapIsString(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name == "string"
	case *ast.StarExpr:
		return textmapIsString(v.X)
	case *ast.ArrayType:
		id, ok := v.Elt.(*ast.Ident)
		return ok && id.Name == "string"
	case *ast.MapType:
		k, kok := v.Key.(*ast.Ident)
		val, vok := v.Value.(*ast.Ident)
		return kok && vok && k.Name == "string" && val.Name == "string"
	}
	return false
}

// textmapStructFields records the exported string-carrying fields of st under prefix and
// descends into anonymous nested structs (a field `Item struct{ Name string }` is keyed
// "prefix.Item.Name"). The type itself may be unexported: the handler response types are.
func textmapStructFields(out map[string]bool, prefix string, st *ast.StructType) {
	for _, fl := range st.Fields.List {
		nested, isStruct := fl.Type.(*ast.StructType)
		if isStruct {
			for _, n := range fl.Names {
				textmapStructFields(out, prefix+"."+n.Name, nested)
			}
			continue
		}
		if !textmapIsString(fl.Type) {
			continue
		}
		for _, n := range fl.Names {
			if n.IsExported() {
				out[prefix+"."+n.Name] = true
			}
		}
	}
}

// textmapFields lists every exported string-carrying field as "dir:Type.Field", for
// exported and unexported struct types alike.
func textmapFields(t testing.TB, root string, dirs []string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no Go files under %s", dir)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			af, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", f, err)
			}
			for _, d := range af.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok {
					continue
				}
				for _, s := range gd.Specs {
					ts, ok := s.(*ast.TypeSpec)
					if !ok {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					textmapStructFields(out, dir+":"+ts.Name.Name, st)
				}
			}
		}
	}
	return out
}

func textmapRows(t testing.TB, path string) [][]string {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- repo path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows [][]string
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rows = append(rows, strings.Split(line, "\t"))
	}
	return rows
}

func textmapFindings(t testing.TB, root string, dirs []string) []string {
	t.Helper()
	var out []string
	have := textmapFields(t, root, dirs)

	frags, _ := filepath.Glob(filepath.Join(root, "docs/textmap.d/fields__*.tsv"))
	if len(frags) == 0 {
		return []string{"docs/textmap.d has no fields__*.tsv fragments"}
	}
	listed := map[string]string{}
	for _, f := range frags {
		for _, r := range textmapRows(t, f) {
			base := filepath.Base(f)
			if len(r) != 2 {
				out = append(out, fmt.Sprintf("%s: want 2 columns (key, class), got %d: %q", base, len(r), strings.Join(r, "|")))
				continue
			}
			if !textmapIn(textmapFieldClasses, r[1]) {
				out = append(out, fmt.Sprintf("%s: %s has unknown class %q (want one of %v)", base, r[0], r[1], textmapFieldClasses))
			}
			if prev, dup := listed[r[0]]; dup {
				out = append(out, fmt.Sprintf("%s: %s is listed twice (%s)", base, r[0], prev))
			}
			listed[r[0]] = r[1]
		}
	}
	for k := range have {
		if _, ok := listed[k]; !ok {
			out = append(out, fmt.Sprintf("field %s is not classified: add a row to docs/textmap.d/fields__*.tsv", k))
		}
	}
	for k := range listed {
		if !have[k] {
			out = append(out, fmt.Sprintf("row %s names a field that no longer exists: remove it", k))
		}
	}

	seen := map[string]bool{}
	for _, r := range textmapRows(t, filepath.Join(root, "docs/textmap.d/matrix.tsv")) {
		if len(r) != 5 {
			out = append(out, fmt.Sprintf("matrix.tsv: want 5 columns, got %d: %q", len(r), strings.Join(r, "|")))
			continue
		}
		cell := r[0] + "/" + r[1]
		if !textmapIn(textmapUserClasses, r[0]) || !textmapIn(textmapOutputClasses, r[1]) {
			out = append(out, fmt.Sprintf("matrix.tsv: unknown cell %s", cell))
		}
		if seen[cell] {
			out = append(out, fmt.Sprintf("matrix.tsv: cell %s listed twice", cell))
		}
		seen[cell] = true
		if !textmapIn(textmapStatuses, r[2]) {
			out = append(out, fmt.Sprintf("matrix.tsv: cell %s has unknown status %q", cell, r[2]))
		}
		if _, err := os.Stat(filepath.Join(root, r[3])); err != nil {
			out = append(out, fmt.Sprintf("matrix.tsv: cell %s refers to %s, which does not exist", cell, r[3]))
		}
		if strings.TrimSpace(r[4]) == "" {
			out = append(out, fmt.Sprintf("matrix.tsv: cell %s has no note", cell))
		}
	}
	for _, in := range textmapUserClasses {
		for _, o := range textmapOutputClasses {
			if !seen[in+"/"+o] {
				out = append(out, fmt.Sprintf("matrix.tsv: cell %s/%s is missing", in, o))
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestTextMap_EveryTextFieldAndOutputIsClassified reports through the rollout wrapper
// (report-only until the row in docs/guard-rollout.d is removed).
func TestTextMap_EveryTextFieldAndOutputIsClassified(t *testing.T) {
	g := guardrules.Rollout(t)
	root := repoRoot(t)
	if n := len(textmapFields(t, root, textmapScanDirs)); n < 300 {
		t.Fatalf("only %d string fields found; the scan was emptied or the directories moved", n)
	}
	for _, f := range textmapFindings(t, root, textmapScanDirs) {
		g.Error(f)
	}
}

// TestTextMap_Calibration is the red/green proof on a scratch tree: a complete map is
// green, and each kind of drift is red.
func TestTextMap_Calibration(t *testing.T) {
	build := func(t *testing.T, structBody, rows, matrixDrop string) string {
		root := t.TempDir()
		write := func(rel, s string) {
			p := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("m/m.go", "package m\n\ntype T struct {\n"+structBody+"}\n")
		write("docs/textmap.d/fields__m.tsv", rows)
		var mx strings.Builder
		for _, in := range textmapUserClasses {
			for _, o := range textmapOutputClasses {
				if in+"/"+o == matrixDrop {
					continue
				}
				mx.WriteString(in + "\t" + o + "\tcovered\tm/m.go\tnote\n")
			}
		}
		write("docs/textmap.d/matrix.tsv", mx.String())
		return root
	}
	dirs := []string{"m"}

	t.Run("complete map is green", func(t *testing.T) {
		root := build(t, "\tName string\n", "m:T.Name\tnames\n", "")
		if got := textmapFindings(t, root, dirs); len(got) != 0 {
			t.Fatalf("want green, got %v", got)
		}
	})
	t.Run("a new string field is red", func(t *testing.T) {
		root := build(t, "\tName string\n\tDummy string\n", "m:T.Name\tnames\n", "")
		got := textmapFindings(t, root, dirs)
		if len(got) != 1 || !strings.Contains(got[0], "m:T.Dummy is not classified") {
			t.Fatalf("want one unclassified finding, got %v", got)
		}
	})
	t.Run("a row for a removed field is red", func(t *testing.T) {
		root := build(t, "\tName string\n", "m:T.Name\tnames\nm:T.Gone\tnames\n", "")
		if got := textmapFindings(t, root, dirs); len(got) != 1 || !strings.Contains(got[0], "no longer exists") {
			t.Fatalf("want one stale finding, got %v", got)
		}
	})
	t.Run("an unknown class is red", func(t *testing.T) {
		root := build(t, "\tName string\n", "m:T.Name\tother\n", "")
		if got := textmapFindings(t, root, dirs); len(got) != 1 || !strings.Contains(got[0], "unknown class") {
			t.Fatalf("want one class finding, got %v", got)
		}
	})
	t.Run("a missing matrix cell is red", func(t *testing.T) {
		root := build(t, "\tName string\n", "m:T.Name\tnames\n", "claims/MCP")
		if got := textmapFindings(t, root, dirs); len(got) != 1 || !strings.Contains(got[0], "claims/MCP is missing") {
			t.Fatalf("want one missing-cell finding, got %v", got)
		}
	})
	t.Run("a string field in an unexported type is red", func(t *testing.T) {
		root := build(t, "\tName string\n}\n\ntype resp struct {\n\tNew string\n", "m:T.Name\tnames\n", "")
		got := textmapFindings(t, root, dirs)
		if len(got) != 1 || !strings.Contains(got[0], "m:resp.New is not classified") {
			t.Fatalf("want one unclassified finding for the unexported type, got %v", got)
		}
	})
	t.Run("a string field in an anonymous nested struct is red", func(t *testing.T) {
		root := build(t, "\tName string\n\tItem struct {\n\t\tLabel string\n\t}\n", "m:T.Name\tnames\n", "")
		got := textmapFindings(t, root, dirs)
		if len(got) != 1 || !strings.Contains(got[0], "m:T.Item.Label is not classified") {
			t.Fatalf("want one unclassified finding for the nested field, got %v", got)
		}
	})
	t.Run("non-string and unexported fields are not required", func(t *testing.T) {
		root := build(t, "\tName string\n\tCount int\n\tsecret string\n", "m:T.Name\tnames\n", "")
		if got := textmapFindings(t, root, dirs); len(got) != 0 {
			t.Fatalf("want green, got %v", got)
		}
	})
}
