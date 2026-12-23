package sast2fuzz

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func openFixture(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// TestClassify_AllClasses runs the manifest emitted for the synthetic SARIF
// against a synthetic coverage profile and fuzz log (testdata/annotate).
func TestClassify_AllClasses(t *testing.T) {
	root := synthRoot(t)
	module, rows, err := ReadManifest(bytes.NewReader(Emit(root, "example.com/synth", loadFixtures(t, root)).Manifest()))
	if err != nil {
		t.Fatal(err)
	}
	cov, lg := &Coverage{}, &FuzzLog{}
	if err := cov.AddProfile(module, openFixture(t, "testdata/annotate/run.cover")); err != nil {
		t.Fatal(err)
	}
	if err := lg.AddLog(openFixture(t, "testdata/annotate/run.log")); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ class, evidence string }{
		"e01295ebafd4": {ReachedClean, "beacon line covered"},              // sql, count 7
		"9981f580c32a": {ReachedClean, "no attributed oracle failure"},     // path, count 3
		"4b2e213ed618": {NotReached, "instrumented but never executed"},    // ssrf Fetch, count 0
		"c72c606ea658": {NotReached, "re-run with -coverpkg=./egress"},     // ssrf Probe, no block
		"d461ca207cf0": {Validated, "oracle fired 1 time(s)"},              // deser, hit + marker
		"4bd695c78f59": {ReachedClean, "beacon line covered"},              // crypto, line in a 0 and a 2 block
		"6fd815850fe0": {NotReached, "inconsistent evidence, not counted"}, // marker without coverage
	}
	got := map[string]Verdict{}
	out := 0
	for _, v := range Classify(rows, cov, lg) {
		if v.Class == OutOfScope {
			out++
			continue
		}
		got[v.Row.Alert.ID] = v
	}
	for id, w := range want {
		v, ok := got[id]
		if !ok {
			t.Errorf("%s: no verdict", id)
			continue
		}
		if v.Class != w.class || !strings.Contains(v.Evidence, w.evidence) {
			t.Errorf("%s: %s (%s), want %s containing %q", id, v.Class, v.Evidence, w.class, w.evidence)
		}
	}
	if len(got) != len(want) || out != 5 {
		t.Errorf("got %d sink verdicts and %d out-of-scope, want %d and 5", len(got), out, len(want))
	}
	if ev := got["c72c606ea658"].Evidence; !strings.Contains(ev, "failed without an oracle marker") {
		t.Errorf("unattributed failure not reported: %s", ev)
	}
	tsv := string(VerdictsTSV(Classify(rows, cov, lg)))
	if !strings.HasPrefix(tsv, "id\tkind\tsink\tfuzz\tclass\tevidence\n") || strings.Count(tsv, "\n") != 13 {
		t.Errorf("verdict TSV shape:\n%s", tsv)
	}
}

// TestClassify_NoEvidence: with no coverage nothing is reached, whatever the log says.
func TestClassify_NoEvidence(t *testing.T) {
	rows := []ManifestRow{{Alert: Alert{ID: "aaaaaaaaaaaa", Kind: KindSQL, File: "a.go", Line: 3}, Fuzz: "FuzzX", Status: "emitted"}}
	lg := &FuzzLog{}
	if err := lg.AddLog(strings.NewReader("x: sast2fuzz-oracle alert=aaaaaaaaaaaa: y\n")); err != nil {
		t.Fatal(err)
	}
	if v := Classify(rows, nil, lg)[0]; v.Class != NotReached {
		t.Errorf("oracle marker without coverage classified %s", v.Class)
	}
}

func TestReadManifest_Rejects(t *testing.T) {
	for name, in := range map[string]string{
		"no header":  manifestHeader + "\nid\tsql\ta.go\t1\t-\t-\t-\t-\tr\temitted\n",
		"bad fields": "# sast2fuzz manifest v1 module=m\nid\tsql\n",
		"bad line":   "# sast2fuzz manifest v1 module=m\nid\tsql\ta.go\tx\t-\t-\t-\t-\tr\temitted\n",
	} {
		if _, _, err := ReadManifest(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCoverage_RejectsMalformed(t *testing.T) {
	for _, in := range []string{"mode: set\nfoo\n", "mode: set\na.go:1.1,2.2 1\n", "mode: set\na.go:1.1,2.2 x 1\n"} {
		if err := (&Coverage{}).AddProfile("m", strings.NewReader(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}
