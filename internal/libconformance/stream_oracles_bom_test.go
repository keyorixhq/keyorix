package libconformance

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"

	yaml "go.yaml.in/yaml/v4"
)

// bomText encodes runes as UTF-8, or as UTF-16 (little or big endian) with a
// leading byte-order mark when enc is "16le" or "16be".
func bomText(enc string, rs ...rune) []byte {
	if enc == "8" {
		return []byte(string(rs))
	}
	put := func(b []byte, u uint16) []byte {
		if enc == "16be" {
			return append(b, byte(u>>8), byte(u))
		}
		return append(b, byte(u), byte(u>>8))
	}
	b := put(nil, 0xFEFF)
	for _, u := range utf16.Encode(rs) {
		b = put(b, u)
	}
	return b
}

const bomRune = 0xFEFF

// bomChunkInvariantInputs are inputs with a byte-order mark that yaml/v4 v4.0.0
// decodes identically for every chunking (measured). They are not the doubled
// leading shape, so they take the regular, non-exempt path: if the predicate is
// ever widened over one of them, TestHasDoubledLeadingBOM goes red.
func bomChunkInvariantInputs() map[string][]byte {
	var comments strings.Builder
	for range 400 {
		comments.WriteString("# c\n")
	}
	return map[string][]byte{
		"utf8 later":                bomText("8", 'a', '\n', bomRune, 'x'),
		"utf8 in quoted scalar":     bomText("8", '"', 'a', bomRune, 'b', '"', '\n'),
		"utf8 in plain scalar":      bomText("8", 'a', bomRune, 'b', '\n'),
		"utf8 bom newline bom":      bomText("8", bomRune, '\n', bomRune, 'x', 'a', 'b'),
		"utf8 triple":               bomText("8", bomRune, bomRune, bomRune, 'x', 'a', 'b'),
		"utf8 doubled in 2nd doc":   []byte("a: 1\n---\n" + string(bomText("8", bomRune, bomRune)) + "b: 2"),
		"utf8 after many comments":  append([]byte(comments.String()), bomText("8", bomRune, 'x', 'a', 'b')...),
		"utf16le later":             append(bomText("16le", 'a', '\n'), 0xFF, 0xFE, 'x', 0),
		"utf16be later":             append(bomText("16be", 'a', '\n'), 0xFE, 0xFF, 0, 'x'),
		"utf8 leading bom, then ab": bomText("8", bomRune, 'a', 'b'),
	}
}

func TestHasDoubledLeadingBOM(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"empty", nil, false},
		{"plain", []byte("a: 1\n"), false},
		{"utf8 leading only", bomText("8", bomRune, 'a'), false},
		{"utf8 doubled", bomText("8", bomRune, bomRune, '\n', 'x'), true},
		{"utf16le leading only", bomText("16le", 'a', 'b'), false},
		{"utf16le doubled", bomText("16le", bomRune, 0x2029, 'x'), true},
		{"utf16be leading only", bomText("16be", 'a', 'b'), false},
		{"utf16be doubled", bomText("16be", bomRune, '\n', 'x'), true},
		// FF FE at an odd offset straddles two code units: not a mark.
		{"utf16le unaligned", []byte{0xFF, 0xFE, 'a', 0x00, 0x00, 0xFF, 0xFE, 0x00}, false},
		// One mark in one encoding and one in another is not a doubled mark.
		{"utf8 then utf16le", append(bomText("8", bomRune), 0xFF, 0xFE), false},
	}
	for name, data := range bomChunkInvariantInputs() {
		cases = append(cases, struct {
			name string
			data []byte
			want bool
		}{name, data, false})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hasDoubledLeadingBOM(c.data); got != c.want {
				t.Fatalf("hasDoubledLeadingBOM(%x) = %v, want %v", c.data, got, c.want)
			}
		})
	}
}

// TestStreamOracles_DoubledLeadingBOMInputs runs hand-built input that starts
// with two byte-order marks through the parser oracles of every entry that
// declares that shape outside the chunk contract.
func TestStreamOracles_DoubledLeadingBOMInputs(t *testing.T) {
	allow := streamAllowlist(t)
	inputs := [][]byte{
		bomText("8", bomRune, bomRune, '\n', 'x', 'a', 'b'),
		bomText("8", bomRune, bomRune, 0x2029, 0x9b19, 'a', 'b'),
		bomText("16le", bomRune, 0x2029, 0x9b19, 'a', 'b'),
		bomText("16be", bomRune, '\n', 'x', 'a', 'b'),
	}
	n := 0
	for _, e := range streamParsers {
		if !e.doubledLeadingBOMChunkDependent {
			continue
		}
		n++
		for i, in := range inputs {
			if !hasDoubledLeadingBOM(in) {
				t.Fatalf("input%d is not a doubled leading mark, so it would not be exempt", i)
			}
			t.Run(fmt.Sprintf("%s/input%d", e.name, i), func(t *testing.T) {
				runParserEntry(t, e, in, allow)
			})
		}
	}
	if n == 0 {
		t.Fatal("no entry declares doubledLeadingBOMChunkDependent: nothing was checked")
	}
}

// TestStreamOracles_BOMChunkInvariantInputsAreCompared runs input with a mark
// that is not the doubled leading shape through the full oracles of the yaml
// decoder entry, chunk and item-count checks included.
func TestStreamOracles_BOMChunkInvariantInputsAreCompared(t *testing.T) {
	allow := streamAllowlist(t)
	for name, in := range bomChunkInvariantInputs() {
		t.Run(name, func(t *testing.T) {
			if hasDoubledLeadingBOM(in) {
				t.Fatalf("input %x is exempt, so the chunk checks would be skipped", in)
			}
			for _, e := range streamParsers {
				if e.doubledLeadingBOMChunkDependent {
					runParserEntry(t, e, in, allow)
				}
			}
		})
	}
}

// TestStreamOracles_DoubledLeadingBOMExemptionIsNarrow pins the exemption to the
// one entry that needs it and to the one input shape that depends on chunking,
// so a chunk-dependent result on any other input or entry still fails.
func TestStreamOracles_DoubledLeadingBOMExemptionIsNarrow(t *testing.T) {
	var names []string
	for _, e := range streamParsers {
		if !e.doubledLeadingBOMChunkDependent {
			continue
		}
		names = append(names, e.name)
		for _, s := range e.seeds {
			if hasDoubledLeadingBOM([]byte(s)) {
				t.Fatalf("%s: seed %q is exempt from the chunk checks, so it would prove nothing", e.name, s)
			}
		}
	}
	if len(names) != 1 || names[0] != "yaml/v4 Decoder.Decode" {
		t.Fatalf("entries exempt for a doubled leading BOM = %q, want only the yaml decoder", names)
	}
}

// TestYAMLV4DoubledLeadingBOMDropsByte pins the go.yaml.in/yaml/v4 v4.0.0
// behaviour the exemption tolerates: a stream that starts with two byte-order
// marks loses the first byte after the first line break on a whole-buffer read
// (the read mode the Keyorix call sites use), but not on a one-byte read. When
// an upstream fix lands, this fails: delete doubledLeadingBOMChunkDependent,
// hasDoubledLeadingBOM and their tests, then pin the fixed behaviour instead.
func TestYAMLV4DoubledLeadingBOMDropsByte(t *testing.T) {
	in := bomText("8", bomRune, bomRune, 't', 'o', 'k', 'e', 'n', ':', ' ', 't', '\n', 's', 'e', 'r', 'v', 'e', 'r', ':', ' ', 's', '\n')
	decode := func(r *bytes.Reader) map[string]string {
		t.Helper()
		var m map[string]string
		if err := yaml.NewDecoder(r).Decode(&m); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return m
	}
	whole := decode(bytes.NewReader(in))
	if _, ok := whole["server"]; ok || whole["erver"] != "s" || whole["token"] != "t" {
		t.Fatalf("whole-buffer read = %v, want token=t and erver=s (first byte after the line break dropped); if upstream fixed this, delete the exemption", whole)
	}
	// The one-byte read does not reproduce the whole-buffer result: here it
	// fails with an error, on other input it keeps the byte.
	var oneByte map[string]string
	if err := yaml.NewDecoder(iotest.OneByteReader(bytes.NewReader(in))).Decode(&oneByte); err == nil && oneByte["erver"] == "s" {
		t.Fatalf("one-byte read = %v, same as the whole-buffer read; if upstream fixed the whole-buffer read the two now agree, delete the exemption", oneByte)
	}
}
