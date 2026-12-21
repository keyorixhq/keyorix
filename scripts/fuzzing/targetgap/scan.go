// Package targetgap finds Fuzz functions in the source tree (every module,
// every build constraint) and compares them with the rig's target list
// (scripts/fuzzing/targets.d/*.conf).
//
// What it verifies: every Fuzz function whose file can be compiled on
// linux/amd64 under SOME tag set is declared in targets.d (or in
// allowlist.d/ with a reason), and every tagged target carries a
// `# fuzz-tags:` line naming the tags that make its function exist.
// What it does NOT verify: that the package compiles under those tags (use
// `go vet -tags`), that the rig actually passes the tags (the rig reads only
// the 3-field line), or Fuzz functions in files this scan cannot parse.
package targetgap

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Target is one (dir, func) pair found in the tree.
type Target struct {
	Dir    string // repo-relative package dir; equals the list's package column
	Name   string
	Module string // repo-relative module dir ("." for the root module)
	// Variants holds, for each file declaring the function, the minimal
	// sorted tag sets (joined by ",") that include that file on linux/amd64.
	// "" means no tag needed. A file excluded on linux/amd64 yields no variant.
	Variants []string
	Files    []string
}

// Tags returns the tag set to put in the list: "" when some variant needs no
// tag, otherwise the first (sorted) variant.
func (t Target) Tags() string {
	if slices.Contains(t.Variants, "") {
		return ""
	}
	if len(t.Variants) == 0 {
		return ""
	}
	return t.Variants[0]
}

// ExtraTagged reports tagged variants of a target that also exists untagged
// (for example scripts/e2e/mp1: a skip stub without the tag, the real
// fuzzer with it).
func (t Target) ExtraTagged() []string {
	if t.Tags() != "" {
		return nil
	}
	var out []string
	for _, v := range t.Variants {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (t Target) Key() string { return t.Dir + "|" + t.Name }

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "testdata": true, "vendor": true,
	".scratch": true, ".claude": true, "web": true,
}

var knownGOOS = map[string]bool{"linux": true, "windows": true, "darwin": true, "freebsd": true,
	"openbsd": true, "netbsd": true, "plan9": true, "solaris": true, "js": true, "wasip1": true,
	"android": true, "ios": true, "aix": true, "dragonfly": true, "illumos": true}
var knownGOARCH = map[string]bool{"amd64": true, "386": true, "arm": true, "arm64": true,
	"wasm": true, "ppc64": true, "ppc64le": true, "mips": true, "mipsle": true, "riscv64": true, "s390x": true,
	"loong64": true, "mips64": true, "mips64le": true}

// platformTag reports whether a tag is satisfied by the reference platform
// (linux/amd64, cgo off, go1.x all true).
func platformTag(tag string) (val, isPlatform bool) {
	switch {
	case tag == "linux", tag == "amd64", tag == "unix":
		return true, true
	case knownGOOS[tag], knownGOARCH[tag]:
		return false, true
	case tag == "cgo":
		return false, true
	case strings.HasPrefix(tag, "go1."):
		return true, true
	}
	return false, false
}

// fileNameExcluded applies the _GOOS/_GOARCH filename rule on linux/amd64.
func fileNameExcluded(name string) bool {
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".go"), "_test")
	parts := strings.Split(base, "_")
	n := len(parts)
	if n >= 3 && knownGOOS[parts[n-2]] && knownGOARCH[parts[n-1]] {
		return parts[n-2] != "linux" || parts[n-1] != "amd64"
	}
	if n >= 2 {
		last := parts[n-1]
		if knownGOOS[last] {
			return last != "linux"
		}
		if knownGOARCH[last] {
			return last != "amd64"
		}
	}
	return false
}

// minimalTagSet returns the smallest sorted tag set (custom tags only) that
// makes expr true on linux/amd64, and false if none exists.
func minimalTagSet(expr constraint.Expr) (string, bool) {
	if expr == nil {
		return "", true
	}
	seen := map[string]bool{}
	var walk func(constraint.Expr)
	walk = func(e constraint.Expr) {
		switch x := e.(type) {
		case *constraint.TagExpr:
			if _, plat := platformTag(x.Tag); !plat {
				seen[x.Tag] = true
			}
		case *constraint.NotExpr:
			walk(x.X)
		case *constraint.AndExpr:
			walk(x.X)
			walk(x.Y)
		case *constraint.OrExpr:
			walk(x.X)
			walk(x.Y)
		}
	}
	walk(expr)
	tags := make([]string, 0, len(seen))
	for t := range seen {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	if len(tags) > 12 {
		return "", false
	}
	best, found := "", false
	bestN := 99
	for mask := 0; mask < 1<<len(tags); mask++ {
		var set []string
		on := map[string]bool{}
		for i, t := range tags {
			if mask>>i&1 == 1 {
				set = append(set, t)
				on[t] = true
			}
		}
		if len(set) >= bestN {
			continue
		}
		if expr.Eval(func(tag string) bool {
			if v, plat := platformTag(tag); plat {
				return v
			}
			return on[tag]
		}) {
			best, found, bestN = strings.Join(set, ","), true, len(set)
		}
	}
	return best, found
}

func isFuzzName(n string) bool {
	if !strings.HasPrefix(n, "Fuzz") {
		return false
	}
	rest := n[len("Fuzz"):]
	return rest == "" || !(rest[0] >= 'a' && rest[0] <= 'z')
}

// Scan walks root and returns every Fuzz function declared in a _test.go
// file, grouped by (dir, name), sorted by key.
func Scan(root string) ([]Target, error) {
	modules := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			rel, _ := filepath.Rel(root, filepath.Dir(p))
			modules[filepath.ToSlash(rel)] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	moduleOf := func(dir string) string {
		for d := dir; ; d = filepath.ToSlash(filepath.Dir(d)) {
			if modules[d] {
				return d
			}
			if d == "." || d == "/" {
				return "."
			}
		}
	}

	byKey := map[string]*Target{}
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		src, err := os.ReadFile(p) // #nosec G304 G122 -- read-only scan of the repo checkout this dev tool was pointed at; nothing is written
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), "func Fuzz") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("targetgap: parse %s: %w", p, err)
		}
		var names []string
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if ok && fd.Recv == nil && isFuzzName(fd.Name.Name) {
				names = append(names, fd.Name.Name)
			}
		}
		if len(names) == 0 {
			return nil
		}
		var expr constraint.Expr
		for _, cg := range f.Comments {
			if cg.Pos() >= f.Package {
				break
			}
			for _, c := range cg.List {
				if constraint.IsGoBuild(c.Text) {
					if expr, err = constraint.Parse(c.Text); err != nil {
						return fmt.Errorf("targetgap: %s: %w", p, err)
					}
				}
			}
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		dir := filepath.ToSlash(filepath.Dir(rel))
		variant, ok := "", !fileNameExcluded(d.Name())
		if ok {
			variant, ok = minimalTagSet(expr)
		}
		for _, n := range names {
			k := dir + "|" + n
			t := byKey[k]
			if t == nil {
				t = &Target{Dir: dir, Name: n, Module: moduleOf(dir)}
				byKey[k] = t
			}
			t.Files = append(t.Files, rel)
			if ok {
				t.Variants = append(t.Variants, variant)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Target, 0, len(byKey))
	for _, t := range byKey {
		sort.Strings(t.Variants)
		sort.Strings(t.Files)
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, nil
}

// Listed is one declared target from targets.d.
type Listed struct {
	Dir, Name, Time string
	Tags            string // from a "# fuzz-tags: a,b" line in the same file; "" if none
	File            string
}

// ReadList parses scripts/fuzzing/targets.d/*.conf under root.
func ReadList(root string) ([]Listed, error) {
	files, err := filepath.Glob(filepath.Join(root, "scripts/fuzzing/targets.d/*.conf"))
	if err != nil {
		return nil, err
	}
	var out []Listed
	for _, f := range files {
		fh, err := os.Open(f) // #nosec G304 -- developer tool reads the committed targets.d files it just globbed
		if err != nil {
			return nil, err
		}
		tags := ""
		var rows []Listed
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			switch {
			case line == "":
			case strings.HasPrefix(line, "#"):
				if v, ok := strings.CutPrefix(line, "# fuzz-tags:"); ok {
					tags = strings.Join(strings.Fields(strings.ReplaceAll(v, " ", "")), "")
				}
			default:
				p := strings.Split(line, "|")
				if len(p) != 3 {
					_ = fh.Close()
					return nil, fmt.Errorf("targetgap: %s: want 3 fields, got %q", f, line)
				}
				rows = append(rows, Listed{Dir: p[0], Name: p[1], Time: p[2], File: filepath.Base(f)})
			}
		}
		_ = fh.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
		for _, r := range rows {
			r.Tags = tags
			out = append(out, r)
		}
	}
	return out, nil
}

// Allow is one allowlist.d entry: a Fuzz function deliberately not listed.
type Allow struct{ Key, Reason string }

// allowFileName is the file name an allowlist key must live in: the key with
// "/" and "|" replaced by "__", plus ".tsv". The loader rejects any other name,
// so a key cannot sit in two files.
func allowFileName(key string) string {
	return strings.NewReplacer("/", "__", "|", "__").Replace(key) + ".tsv"
}

// ReadAllow parses the allowlist directory (GUARD-COLLISION-NOV-1: one file per
// entry, never a shared flat list). Each *.tsv file holds exactly one row
// "<dir>|<FuzzName>\t<reason>" and is named allowFileName(key); '#' lines and
// blanks are ignored; a reason under 10 characters is an error. Other files
// (the README) are ignored.
func ReadAllow(dir string) ([]Allow, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Allow
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tsv") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(path) // #nosec G304 -- entry of the allowlist directory this dev tool just listed
		if err != nil {
			return nil, err
		}
		var rows []Allow
		for i, line := range strings.Split(string(b), "\n") {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			k, r, ok := strings.Cut(line, "\t")
			if !ok || len(strings.TrimSpace(r)) < 10 {
				return nil, fmt.Errorf("targetgap: %s:%d: entry needs a TAB and a reason of at least 10 characters", path, i+1)
			}
			rows = append(rows, Allow{Key: strings.TrimSpace(k), Reason: strings.TrimSpace(r)})
		}
		if len(rows) != 1 {
			return nil, fmt.Errorf("targetgap: %s: want exactly one entry, found %d", path, len(rows))
		}
		if want := allowFileName(rows[0].Key); e.Name() != want {
			return nil, fmt.Errorf("targetgap: %s: file for %s must be named %s", path, rows[0].Key, want)
		}
		out = append(out, rows[0])
	}
	return out, nil
}

// Check returns the problems: unlisted targets, tag mismatches, stale list
// rows, stale or redundant allow entries.
func Check(tree []Target, list []Listed, allow []Allow) []string {
	var probs []string
	listed := map[string]Listed{}
	for _, l := range list {
		listed[l.Dir+"|"+l.Name] = l
	}
	allowed := map[string]bool{}
	for _, a := range allow {
		allowed[a.Key] = true
	}
	inTree := map[string]Target{}
	for _, t := range tree {
		inTree[t.Key()] = t
	}
	for _, t := range tree {
		k := t.Key()
		if len(t.Variants) == 0 {
			// not compilable on linux/amd64 under any tag set
			if !listed[k].isZero() {
				probs = append(probs, fmt.Sprintf("list declares %s but its only files (%s) are excluded on linux/amd64", k, strings.Join(t.Files, ", ")))
			}
			continue
		}
		l, ok := listed[k]
		switch {
		case !ok && allowed[k]:
		case !ok:
			probs = append(probs, fmt.Sprintf("MISSING %s (module %s, tags %q, %s): add scripts/fuzzing/targets.d/<slug>__%s.conf or a scripts/fuzzing/targetgap/allowlist.d/ file with a reason", k, t.Module, t.Tags(), t.Files[0], t.Name))
		case ok && allowed[k]:
			probs = append(probs, fmt.Sprintf("allowlist entry %s is listed in targets.d: remove its file from allowlist.d/", k))
		case l.Tags != t.Tags():
			probs = append(probs, fmt.Sprintf("TAGS %s: tree needs %q, %s carries `# fuzz-tags: %s`", k, t.Tags(), l.File, l.Tags))
		}
	}
	for _, l := range list {
		if _, ok := inTree[l.Dir+"|"+l.Name]; !ok {
			probs = append(probs, fmt.Sprintf("STALE list row %s|%s (%s): no such Fuzz function in the tree", l.Dir, l.Name, l.File))
		}
	}
	for _, a := range allow {
		if _, ok := inTree[a.Key]; !ok {
			probs = append(probs, fmt.Sprintf("STALE allowlist entry %s: no such Fuzz function in the tree", a.Key))
		}
	}
	sort.Strings(probs)
	return probs
}

func (l Listed) isZero() bool { return l.Name == "" }
