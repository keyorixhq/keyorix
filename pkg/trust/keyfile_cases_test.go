package trust

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestKeyFileCases runs every row of testdata/keyfile-cases.tsv, the table
// scripts/release/trustembed runs through the release gate, through the parser and registry a
// built binary uses at start (DefaultRegistry). Each line of the row's update.pub, its comment
// cut off, is passed on as written, joined with ",": what a build that bypassed the gate's
// line filter (a hand `go build -ldflags`, TRUST_UPDATE_KEYS) would embed.
func TestKeyFileCases(t *testing.T) {
	src, err := os.ReadFile("testdata/keyfile-cases.tsv")
	if err != nil {
		t.Fatal(err)
	}
	const (
		k1  = "Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="
		k2  = "hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk="
		lic = "lic-2026=g/ivO0JTDk2u42W3ZRojV/w3rUZSVQ5ToP0j+BuEXgA=@2999-12-31"
	)
	origUpdate, origLicense := updateKeysB64, licenseKeysB64
	t.Cleanup(func() { updateKeysB64, licenseKeysB64 = origUpdate, origLicense })

	n := 0
	for i, line := range strings.Split(string(src), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 5 {
			t.Fatalf("line %d: %d columns, want 5", i+1, len(f))
		}
		body, err := strconv.Unquote(f[4])
		if err != nil {
			t.Fatalf("line %d: update.pub is not a Go string literal: %v", i+1, err)
		}
		body = strings.NewReplacer("{K1}", k1, "{K2}", k2).Replace(body)
		var spec []string
		for l := range strings.SplitSeq(body, "\n") {
			l, _, _ = strings.Cut(l, "#")
			if strings.TrimSpace(l) != "" {
				spec = append(spec, l)
			}
		}
		name, want := f[0], f[2]
		n++
		t.Run(name, func(t *testing.T) {
			updateKeysB64, licenseKeysB64 = strings.Join(spec, ","), lic
			r, err := DefaultRegistry()
			got := map[bool]string{true: "ok", false: "refuse"}[err == nil]
			if got != want {
				t.Fatalf("binary: %s, want %s (spec %q, err %v)", got, want, updateKeysB64, err)
			}
			if err == nil && len(r.KeyIDs(PurposeUpdate)) != len(spec) {
				t.Fatalf("binary trusts %v, want one key per line of %q", r.KeyIDs(PurposeUpdate), updateKeysB64)
			}
		})
	}
	if n == 0 {
		t.Fatal("no cases in testdata/keyfile-cases.tsv")
	}
}
