package sast2fuzz

import (
	"fmt"
	"strings"
	"testing"
)

func TestLoadSARIF_DialectsDedupAndSkips(t *testing.T) {
	as := loadFixtures(t, synthRoot(t))
	got := map[string]Alert{}
	skips := map[string]int{}
	for _, a := range as {
		if a.Skip != "" {
			skips[a.Skip]++
			continue
		}
		key := fmt.Sprintf("%s:%d", a.File, a.Line)
		if _, dup := got[key]; dup {
			t.Errorf("%s emitted twice", key)
		}
		got[key] = a
	}
	want := map[string]string{
		"store/store.go:16":   KindSQL,
		"store/store.go:21":   KindPath,
		"api/api.go:45":       KindCommand,
		"egress/egress.go:31": KindSSRF,
		"egress/egress.go:40": KindSSRF,
		"codec/codec.go:13":   KindDeser,
		"codec/codec.go:19":   KindCrypto,
	}
	if len(got) != len(want) {
		t.Errorf("got %d sink alerts, want %d: %v", len(got), len(want), got)
	}
	for k, kind := range want {
		if got[k].Kind != kind {
			t.Errorf("%s: kind %q, want %q", k, got[k].Kind, kind)
		}
	}
	// gosec G201 and CodeQL go/sql-injection on one line merge into one alert.
	if r := strings.Join(got["store/store.go:16"].Rules, ","); r != "codeql:go/sql-injection,gosec:G201" {
		t.Errorf("dedup rules = %q", r)
	}
	// A result carrying only ruleIndex resolves through the rules table.
	if r := strings.Join(got["codec/codec.go:19"].Rules, ","); r != "gosec:G401" {
		t.Errorf("ruleIndex rules = %q", r)
	}
	wantSkips := map[string]int{"generated-file": 1, "test-file": 1, "unknown-sink-kind": 2, "uri-outside-root": 1}
	for k, n := range wantSkips {
		if skips[k] != n {
			t.Errorf("skip %s = %d, want %d (all: %v)", k, skips[k], n, skips)
		}
	}
	for _, a := range as {
		if a.Skip == "uri-outside-root" && a.File != "file:///elsewhere/other/x.go" {
			t.Errorf("out-of-root uri rewritten to %q; it must stay verbatim so the id does not depend on -root", a.File)
		}
	}
}

func TestAlertIDStable(t *testing.T) {
	// Pinned: ids join manifests, skeleton names and fuzz-log markers across runs.
	if id := AlertID(KindSQL, "store/store.go", 16); id != "e01295ebafd4" {
		t.Errorf("AlertID changed: %s", id)
	}
	if AlertID(KindSQL, "a.go", 1) == AlertID(KindPath, "a.go", 1) {
		t.Error("kind must be part of the id")
	}
}

func TestClassifyRule(t *testing.T) {
	cases := []struct {
		tool, rule string
		cwes       []int
		want       string
	}{
		{"gosec", "G304", nil, KindPath},
		{"gosec", "G107", []int{88}, KindSSRF}, // the rule table wins over the CWE
		{"gosec", "G104", []int{703}, ""},
		{"gosec", "G302", []int{276}, ""}, // file permissions: not a fuzzable sink
		{"CodeQL", "go/command-injection", nil, KindCommand},
		{"CodeQL", "go/unknown-query", []int{918}, KindSSRF},
		{"Semgrep OSS", "x.y.tainted-sql-string", nil, KindSQL},
		{"Semgrep OSS", "x.y.naming", nil, ""},
		{"Semgrep OSS", "x.y.z", []int{502}, KindDeser},
		{"any", "r", []int{327}, KindCrypto},
	}
	for _, c := range cases {
		if got := ClassifyRule(c.tool, c.rule, c.cwes); got != c.want {
			t.Errorf("ClassifyRule(%s, %s, %v) = %q, want %q", c.tool, c.rule, c.cwes, got, c.want)
		}
	}
}

func TestParseSinkSpec(t *testing.T) {
	a, err := ParseSinkSpec("internal/x/y.go:12:ssrf")
	if err != nil || a.File != "internal/x/y.go" || a.Line != 12 || a.Kind != KindSSRF || a.ID != AlertID(KindSSRF, "internal/x/y.go", 12) {
		t.Fatalf("got %+v, %v", a, err)
	}
	for _, bad := range []string{"y.go:12", "y.go:x:sql", "y.go:12:nosuchkind", "../y.go:3:sql", "/abs/y.go:3:sql", "y.go:0:sql"} {
		if _, err := ParseSinkSpec(bad); err == nil {
			t.Errorf("ParseSinkSpec(%q) accepted", bad)
		}
	}
}
