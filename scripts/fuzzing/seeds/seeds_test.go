package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const repoRoot = "../../.."

// argTypes is the f.Add signature of every target the generator emits for.
var argTypes = map[string][]string{
	"FuzzDecodePATScopes":           {"string"},
	"FuzzDecodePATCIDRs":            {"string"},
	"FuzzPATRestrictionAllows":      {"[]byte"},
	"FuzzKeyorixHTTPAPISequence":    {"[]byte"},
	"FuzzConcurrentOpsLinearizable": {"[]byte"},
	"FuzzADRTemporalSequence":       {"uint8", "uint8", "uint8", "uint8"},
}

func generate(t *testing.T) []Seed {
	t.Helper()
	seeds, err := Generate(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	return seeds
}

func TestSeedsDeterministic(t *testing.T) {
	a, b := generate(t), generate(t)
	if len(a) != len(b) || len(a) == 0 {
		t.Fatalf("runs gave %d and %d seeds", len(a), len(b))
	}
	for i := range a {
		if a[i].Dir != b[i].Dir || a[i].Target != b[i].Target || a[i].Name() != b[i].Name() || !bytes.Equal(a[i].File(), b[i].File()) {
			t.Fatalf("seed %d differs between runs: %s/%s vs %s/%s", i, a[i].Target, a[i].Name(), b[i].Target, b[i].Name())
		}
	}
}

func TestSeedsFormSizeAndSources(t *testing.T) {
	sources := map[string]map[string]bool{}
	for _, s := range generate(t) {
		want, ok := argTypes[s.Target]
		if !ok {
			t.Fatalf("target %s has no declared signature", s.Target)
		}
		b := s.File()
		if len(b) >= MaxSeedBytes {
			t.Errorf("%s %s: %d bytes, limit %d", s.Target, s.Name(), len(b), MaxSeedBytes)
		}
		lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		if lines[0] != "go test fuzz v1" || len(lines)-1 != len(want) {
			t.Errorf("%s %s: header or arity wrong: %q", s.Target, s.Name(), lines)
			continue
		}
		for i, ty := range want {
			l := lines[i+1]
			if !strings.HasPrefix(l, ty+"(") || !strings.HasSuffix(l, ")") {
				t.Errorf("%s %s: arg %d is %q, want type %s", s.Target, s.Name(), i, l, ty)
				continue
			}
			inner := l[len(ty)+1 : len(l)-1]
			if ty == "uint8" {
				if _, err := strconv.ParseUint(inner, 10, 8); err != nil {
					t.Errorf("%s %s: %v", s.Target, s.Name(), err)
				}
			} else if _, err := strconv.Unquote(inner); err != nil {
				t.Errorf("%s %s: arg %d does not unquote: %v", s.Target, s.Name(), i, err)
			}
		}
		if sources[s.Target] == nil {
			sources[s.Target] = map[string]bool{}
		}
		sources[s.Target][s.Source] = true
	}
	if len(sources) != len(argTypes) {
		t.Errorf("seeds for %d targets, want %d: %v", len(sources), len(argTypes), sources)
	}
	distinct := map[string]bool{}
	for _, m := range sources {
		for src := range m {
			distinct[src] = true
		}
	}
	if len(distinct) < 3 {
		t.Errorf("seeds come from %v, want smt, adr and cover", distinct)
	}
}

// Seeds are derived from the specification only: none may carry the secret
// values the harness worlds hold, and the generator has no input that reads a
// stored crash or corpus file.
func TestSeedsCarryNoSecrets(t *testing.T) {
	banned := []string{"VALUE-A", "VALUE-B", "Bearer", "password", "PRIVATE KEY"}
	for _, s := range generate(t) {
		for _, w := range banned {
			if strings.Contains(string(s.File()), w) {
				t.Errorf("%s %s contains %q", s.Target, s.Name(), w)
			}
		}
	}
}

func TestPATVocabMatches(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, rulesDir, "pat_authz_metamorphic_fuzz_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)var patFuzzVocab = \[\]string\{(.*?)\n\}`).FindSubmatch(src)
	if m == nil {
		t.Fatal("patFuzzVocab not found")
	}
	var got []string
	for _, q := range regexp.MustCompile(`"(?:[^"\\]|\\.)*"`).FindAllString(string(m[1]), -1) {
		u, err := strconv.Unquote(q)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, u)
	}
	if strings.Join(got, "\x00") != strings.Join(patVocab, "\x00") {
		t.Fatalf("patVocab drifted from patFuzzVocab:\n got %q\nwant %q", patVocab, got)
	}
}

func TestEncodePATAllowsLayout(t *testing.T) {
	// perms ["secrets.read", "ab"], project 1, env 2, query "*", project 3, env 0.
	b, ok := encodePATAllows([]string{"secrets.read", "ab"}, 1, 2, "*", 3, 0)
	want := []byte{2, 1, 0, 0, 2, 'a', 'b', 1, 2, 1, 5, 3, 0}
	if !ok || !bytes.Equal(b, want) {
		t.Fatalf("got %v %v, want %v", b, ok, want)
	}
	if _, ok := encodePATAllows([]string{"longer-than-six"}, 0, 0, "*", 0, 0); ok {
		t.Fatal("a token over six bytes must be skipped")
	}
	if _, ok := encodePATAllows(nil, 4, 0, "*", 0, 0); ok {
		t.Fatal("project 4 aliases project 0 and must be skipped")
	}
}

func TestADRSeedsFollowEnforcedRows(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs/fuzzing/adr-temporal-claims.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	enforced := 0
	for _, l := range strings.Split(string(raw), "\n") {
		if f := strings.Split(l, "\t"); len(f) >= 8 && !strings.HasPrefix(l, "#") && f[7] == "enforced" {
			enforced++
		}
	}
	rows := map[string]bool{}
	for _, s := range generate(t) {
		if s.Target == "FuzzADRTemporalSequence" {
			rows[s.Args[0]] = true
		}
	}
	if enforced == 0 || len(rows) == 0 || len(rows) > enforced {
		t.Fatalf("%d enforced rows, seeds name %d distinct rows", enforced, len(rows))
	}
}

func TestTransitionCover(t *testing.T) {
	m := accessModel()
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	cover := transitionCover(m)
	if len(cover) != 9*len(m.Inputs) {
		t.Fatalf("cover has %d words, want %d (every transition of 9 states)", len(cover), 9*len(m.Inputs))
	}
	hit := map[[2]int]bool{}
	for _, w := range cover {
		s := m.Init
		for _, a := range w[:len(w)-1] {
			s = m.Next[s][a]
		}
		hit[[2]int{s, w[len(w)-1]}] = true
		if len(w) > 5 {
			t.Errorf("word %v longer than the shortest access (4) plus one input", w)
		}
	}
	if len(hit) != len(cover) {
		t.Fatalf("cover words reach %d distinct transitions of %d", len(hit), len(cover))
	}
	// read-A after grant-A is the one allowed read of project A from the start.
	outs, _ := m.Run([]int{0, 2})
	if outs[1] != "allow" {
		t.Fatalf("read after grant answers %q", outs[1])
	}
	outs, _ = m.Run([]int{0, 1, 2})
	if outs[2] != "deny" {
		t.Fatalf("read after revoke answers %q", outs[2])
	}
}

func TestIntoTestdataNeedsOnly(t *testing.T) {
	if err := run(repoRoot, t.TempDir(), true, ""); err == nil {
		t.Fatal("-into-testdata without -only must be refused")
	}
}

func TestRunWritesMirrorLayout(t *testing.T) {
	out := t.TempDir()
	if err := run(repoRoot, out, false, "FuzzPATRestrictionAllows"); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(out, rulesDir, "testdata/fuzz/FuzzPATRestrictionAllows/spec-smt-*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no seeds written: %v %v", files, err)
	}
	if _, err := os.Stat(filepath.Join(out, httpDir)); err == nil {
		t.Fatal("-only wrote another target's directory")
	}
}
