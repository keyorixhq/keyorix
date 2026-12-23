package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fixture: Handler (entry) calls four functions that each hold one exec sink.
// Replay profile runs fa and fb; DAST profile runs fa and fc; fd is in neither.
// notreach holds a sink but no entry function calls it.
const neverSrc = `package http

import "os/exec"

func Handler(a string) {
	fa(a)
	fb(a)
	fc(a)
	fd(a)
}

func fa(a string) {
	_ = exec.Command(a)
}

func fb(a string) {
	_ = exec.Command(a)
}

func fc(a string) {
	_ = exec.Command(a)
}

func fd(a string) {
	_ = exec.Command(a)
}

func notreach(a string) {
	_ = exec.Command(a)
}
`

func neverFixture(t *testing.T) (root string, rows []Row, funcs []Func) {
	t.Helper()
	root = t.TempDir()
	for name, src := range map[string]string{"go.mod": "module " + synthMod + "\n\ngo 1.22\n", "server/http/n.go": neverSrc} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rows, funcs, err := ScanAll(root, synthMod)
	if err != nil {
		t.Fatal(err)
	}
	return root, rows, funcs
}

// synthProfile writes a synthetic text profile: one block spanning each named
// function body, count n (0 = instrumented but not run).
func synthProfile(t *testing.T, funcs []Func, counts map[string]int) Profile {
	t.Helper()
	var b strings.Builder
	b.WriteString("mode: set\n")
	for _, f := range funcs {
		n, ok := counts[f.Name]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "%s/%s:%d.1,%d.2 1 %d\n", synthMod, f.File, f.Start+1, f.End, n)
	}
	p := filepath.Join(t.TempDir(), "p.out")
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	pr, err := ReadProfiles([]string{p}, synthMod)
	if err != nil {
		t.Fatal(err)
	}
	return pr
}

func byName(rows []FuncRow, name string) FuncRow {
	for _, r := range rows {
		if r.Func == name {
			return r
		}
	}
	return FuncRow{}
}

// replay-only: DAST nil. Every combination row must say unknown for DAST.
func TestNeverMissingDASTIsUnknownNotNo(t *testing.T) {
	_, rows, funcs := neverFixture(t)
	replay := synthProfile(t, funcs, map[string]int{"fa": 1, "fb": 1, "fc": 0, "fd": 0, "notreach": 0})
	out := NeverMap(rows, funcs, Inputs{Fuzz: replay})
	for _, n := range []string{"fa", "fb", "fc", "fd", "notreach"} {
		if d := byName(out, n).DAST; d != unknown {
			t.Errorf("%s: dast = %q with no DAST profile, want %q", n, d, unknown)
		}
	}
	// An empty (given but instrumenting nothing) profile is also unknown, not no.
	out = NeverMap(rows, funcs, Inputs{Fuzz: replay, DAST: Profile{}})
	if d := byName(out, "fc").DAST; d != unknown {
		t.Errorf("fc: dast = %q with an empty DAST profile, want %q", d, unknown)
	}
	// With DAST unknown the backlog keeps replay=no functions: fc and fd.
	if byName(out, "fc").Rank == 0 || byName(out, "fd").Rank == 0 || byName(out, "fa").Rank != 0 {
		t.Errorf("backlog membership wrong: %+v", out)
	}
}

func TestNeverAllFourCombinations(t *testing.T) {
	_, rows, funcs := neverFixture(t)
	replay := synthProfile(t, funcs, map[string]int{"fa": 1, "fb": 1, "fc": 0, "fd": 0, "notreach": 0})
	dast := synthProfile(t, funcs, map[string]int{"fa": 1, "fb": 0, "fc": 1, "fd": 0, "notreach": 0})
	out := NeverMap(rows, funcs, Inputs{Fuzz: replay, DAST: dast})
	want := map[string][2]string{"fa": {yes, yes}, "fb": {yes, no}, "fc": {no, yes}, "fd": {no, no}}
	for n, w := range want {
		if r := byName(out, n); r.Replay != w[0] || r.DAST != w[1] {
			t.Errorf("%s: replay/dast = %s/%s, want %s/%s", n, r.Replay, r.DAST, w[0], w[1])
		}
	}
	// Backlog = neither + sink + entry-reachable: only fd. fc is DAST-reached,
	// notreach has no entry, fa/fb are replayed.
	var ranked []string
	for _, r := range out {
		if r.Rank > 0 {
			ranked = append(ranked, r.Func)
		}
	}
	if len(ranked) != 1 || ranked[0] != "fd" {
		t.Errorf("backlog = %v, want [fd]", ranked)
	}
	fd := byName(out, "fd")
	if !fd.EntryReach || fd.Depth != 1 || !strings.HasSuffix(fd.Entry, "|Handler") || len(fd.Sinks) != 1 || fd.Sinks[0] != "exec" {
		t.Errorf("fd entry/sink data wrong: %+v", fd)
	}
	if nr := byName(out, "notreach"); nr.EntryReach || nr.Rank != 0 {
		t.Errorf("notreach must not be ranked or entry-reachable: %+v", nr)
	}
}

func TestNeverOutputsAreDigestOnly(t *testing.T) {
	_, rows, funcs := neverFixture(t)
	replay := synthProfile(t, funcs, map[string]int{"fa": 1, "fb": 0, "fc": 0, "fd": 0})
	out := NeverMap(rows, funcs, Inputs{Fuzz: replay})
	var jb, mb bytes.Buffer
	jw, mw := bufio.NewWriter(&jb), bufio.NewWriter(&mb)
	if err := WriteNeverJSON(jw, out, false, 30); err != nil {
		t.Fatal(err)
	}
	WriteNeverMD(mw, out, false, 30)
	_ = jw.Flush()
	_ = mw.Flush()
	var d NeverDoc
	if err := json.Unmarshal(jb.Bytes(), &d); err != nil || d.DASTGiven || len(d.Backlog) == 0 || len(d.Packages) == 0 {
		t.Fatalf("json: err=%v doc=%+v", err, d)
	}
	for _, s := range []string{jb.String(), mb.String()} {
		if strings.Contains(s, "exec.Command(") {
			t.Errorf("output carries source text")
		}
	}
	if !strings.Contains(mb.String(), "`unknown`, not `no`") {
		t.Errorf("Markdown must say DAST unknown when no profile was given")
	}
}
