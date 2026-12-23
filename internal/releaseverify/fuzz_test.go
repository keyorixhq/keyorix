package releaseverify

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"unicode"
)

// FuzzParseChecksums: the parser must never panic, and whatever it accepts must be
// safe to join onto a directory and must round-trip through the canonical form.
func FuzzParseChecksums(f *testing.F) {
	d := strings.Repeat("a", 64)
	f.Add([]byte(d + "  keyorix_linux_amd64\n"))
	f.Add([]byte(d + "  a\n" + d + "  b"))
	f.Add([]byte(d + "  ../x\n"))
	f.Add([]byte(d + "  /abs\n"))
	f.Add([]byte(d + " *bin\n"))
	f.Add([]byte(d + "  a\r\n"))
	f.Add([]byte(d + "  a\n" + d + "  A\n"))
	f.Add([]byte("\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkChecksumsStream(t, data)
		entries, err := ParseChecksums(bytes.NewReader(data))
		if err != nil {
			if entries != nil {
				t.Fatalf("entries returned with error %v", err)
			}
			return
		}
		if len(entries) == 0 {
			t.Fatal("accepted a manifest with no entries")
		}
		seen := map[string]bool{}
		for _, e := range entries {
			for _, r := range e.Name {
				if !unicode.IsPrint(r) || unicode.Is(unicode.Bidi_Control, r) {
					t.Fatalf("accepted name %q with non-printable or bidi-control rune %U", e.Name, r)
				}
			}
		}
		var canon strings.Builder
		for _, e := range entries {
			if err := checkName(e.Name); err != nil {
				t.Fatalf("accepted unsafe name %q: %v", e.Name, err)
			}
			if strings.ContainsAny(e.Name, "/\\") || e.Name == ".." || e.Name == "." {
				t.Fatalf("accepted traversal name %q", e.Name)
			}
			k := strings.ToLower(e.Name)
			if seen[k] {
				t.Fatalf("accepted duplicate %q", e.Name)
			}
			seen[k] = true
			fmt.Fprintf(&canon, "%x  %s\n", e.Digest, e.Name)
		}
		again, err := ParseChecksums(strings.NewReader(canon.String()))
		if err != nil {
			t.Fatalf("canonical form does not reparse: %v\n%s", err, canon.String())
		}
		if len(again) != len(entries) {
			t.Fatalf("round trip changed entry count %d -> %d", len(entries), len(again))
		}
		for i := range entries {
			if again[i] != entries[i] {
				t.Fatalf("round trip changed entry %d", i)
			}
		}
	})
}
