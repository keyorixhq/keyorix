package docsdrift

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The recovery key's storage text (ADR-108 Amendment 1, item 3) is four lines:
// "Keep it:" and three rules. The key screen and the recovery sheet print them
// from server/admin/recovery_key_ceremony.go; the docs below repeat them for
// operators who run the command without reading the screen first. This file
// checks that every "Keep it:" block in those documents is exactly the code's
// rules, in order. It does not check other wording around the blocks.

const recoveryKeyCeremonySource = "server/admin/recovery_key_ceremony.go"

// recoveryKeyStorageDocs are the documents that carry the storage text, and how
// many "Keep it:" blocks each holds (the ADR has the key screen and the sheet).
var recoveryKeyStorageDocs = map[string]int{
	"docs/SELF_HOSTING.md":             1,
	"QUICK_START.md":                   1,
	"docs/operator/j5-lost-admin.md":   1,
	"docs/adr-108-cli-server-split.md": 2,
}

// codeStorageRules reads the recoveryKeyStorageRules literal from the source
// and checks the file prints the "Keep it:" lead in front of them.
func codeStorageRules(root string) ([]string, error) {
	path := filepath.Join(root, recoveryKeyCeremonySource)
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return nil, err
	}
	var rules []string
	lead := false
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			if len(n.Names) == 1 && n.Names[0].Name == "recoveryKeyStorageRules" && len(n.Values) == 1 {
				if cl, ok := n.Values[0].(*ast.CompositeLit); ok {
					for _, e := range cl.Elts {
						if bl, ok := e.(*ast.BasicLit); ok && bl.Kind == token.STRING {
							s, _ := strconv.Unquote(bl.Value)
							rules = append(rules, s)
						}
					}
				}
			}
		case *ast.BasicLit:
			if n.Kind == token.STRING && n.Value == `"Keep it:"` {
				lead = true
			}
		}
		return true
	})
	if len(rules) != 3 {
		return nil, fmt.Errorf("%s: found %d string rules in recoveryKeyStorageRules, want 3", recoveryKeyCeremonySource, len(rules))
	}
	if !lead {
		return nil, fmt.Errorf(`%s: no "Keep it:" lead line`, recoveryKeyCeremonySource)
	}
	return rules, nil
}

// docStorageBlocks returns, for every line of doc ending in "Keep it:", the
// bullets that follow it (blank lines before the first bullet skipped, the
// bullet marker and indentation removed).
func docStorageBlocks(doc string) [][]string {
	lines := strings.Split(doc, "\n")
	var blocks [][]string
	for i, l := range lines {
		if !strings.HasSuffix(strings.TrimSpace(l), "Keep it:") {
			continue
		}
		var block []string
		j := i + 1
		for j < len(lines) && strings.TrimSpace(lines[j]) == "" {
			j++
		}
		for ; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if !strings.HasPrefix(t, "- ") {
				break
			}
			block = append(block, strings.TrimPrefix(t, "- "))
		}
		blocks = append(blocks, block)
	}
	return blocks
}

// checkRecoveryKeyStorageText returns one message per difference between the
// code's storage rules and the docs under root.
func checkRecoveryKeyStorageText(root string) []string {
	rules, err := codeStorageRules(root)
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	for doc, want := range recoveryKeyStorageDocs {
		body, err := os.ReadFile(filepath.Join(root, doc)) // #nosec G304 -- fixed repo paths
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		blocks := docStorageBlocks(string(body))
		if len(blocks) != want {
			problems = append(problems, fmt.Sprintf(`%s: %d "Keep it:" blocks, want %d`, doc, len(blocks), want))
		}
		for bi, block := range blocks {
			if strings.Join(block, "\n") != strings.Join(rules, "\n") {
				problems = append(problems, fmt.Sprintf("%s: \"Keep it:\" block %d is\n  %s\nwant (%s)\n  %s",
					doc, bi+1, strings.Join(block, "\n  "), recoveryKeyCeremonySource, strings.Join(rules, "\n  ")))
			}
		}
	}
	return problems
}

func TestRecoveryKeyStorageText_DocsEqualCode(t *testing.T) {
	for _, p := range checkRecoveryKeyStorageText(repoRoot(t)) {
		t.Error(p)
	}
}

// The check goes red when one storage line is edited in the code or in any
// one document.
func TestRecoveryKeyStorageText_RedOnAnEditedLine(t *testing.T) {
	root := repoRoot(t)
	files := []string{recoveryKeyCeremonySource}
	for doc := range recoveryKeyStorageDocs {
		files = append(files, doc)
	}
	copyTree := func(t *testing.T) string {
		dst := t.TempDir()
		for _, f := range files {
			b, err := os.ReadFile(filepath.Join(root, f)) // #nosec G304 -- fixed repo paths
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(dst, filepath.Dir(f)), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dst, f), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dst
	}
	if p := checkRecoveryKeyStorageText(copyTree(t)); len(p) != 0 {
		t.Fatalf("the unedited copy already differs: %v", p)
	}
	edits := map[string]func(string) string{
		"one word": func(s string) string {
			return strings.Replace(s, "two copies in different places", "two copies in one place", 1)
		},
		"a changed phrase": func(s string) string {
			return strings.Replace(s, "removable media in a safe", "REMOVED", 1)
		},
	}
	for _, f := range files {
		for name, edit := range edits {
			t.Run(f+"/"+name, func(t *testing.T) {
				dst := copyTree(t)
				p := filepath.Join(dst, f)
				b, err := os.ReadFile(p) // #nosec G304 -- test copy
				if err != nil {
					t.Fatal(err)
				}
				edited := edit(string(b))
				if edited == string(b) {
					t.Fatalf("%s: the edit did not apply", f)
				}
				if err := os.WriteFile(p, []byte(edited), 0o600); err != nil {
					t.Fatal(err)
				}
				if len(checkRecoveryKeyStorageText(dst)) == 0 {
					t.Errorf("an edited storage line in %s went unnoticed", f)
				}
			})
		}
	}
}
