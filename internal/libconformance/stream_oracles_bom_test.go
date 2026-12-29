package libconformance

import (
	"fmt"
	"testing"
	"unicode/utf16"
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

func TestHasInStreamBOM(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"empty", nil, false},
		{"plain", []byte("a: 1\n"), false},
		{"utf8 leading only", bomText("8", bomRune, 'a'), false},
		{"utf8 doubled", bomText("8", bomRune, bomRune, '\n', 'x'), true},
		{"utf8 later", bomText("8", 'a', '\n', bomRune, 'x'), true},
		{"utf16le leading only", bomText("16le", 'a', 'b'), false},
		{"utf16le doubled", bomText("16le", bomRune, 0x2029, 'x'), true},
		{"utf16be leading only", bomText("16be", 'a', 'b'), false},
		{"utf16be doubled", bomText("16be", bomRune, '\n', 'x'), true},
		// FF FE at an odd offset straddles two code units: not a mark.
		{"utf16le unaligned", []byte{0xFF, 0xFE, 'a', 0x00, 0x00, 0xFF, 0xFE, 0x00}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hasInStreamBOM(c.data); got != c.want {
				t.Fatalf("hasInStreamBOM(%x) = %v, want %v", c.data, got, c.want)
			}
		})
	}
}

// TestStreamOracles_InStreamBOMInputs runs hand-built input with a byte-order
// mark after the stream start through the parser oracles of every entry that
// declares such input outside the chunk contract.
func TestStreamOracles_InStreamBOMInputs(t *testing.T) {
	allow := streamAllowlist(t)
	inputs := [][]byte{
		bomText("8", bomRune, bomRune, '\n', 'x', 'a', 'b'),
		bomText("8", bomRune, bomRune, 0x2029, 0x9b19, 'a', 'b'),
		bomText("16le", bomRune, 0x2029, 0x9b19, 'a', 'b'),
		bomText("16be", bomRune, '\n', 'x', 'a', 'b'),
	}
	n := 0
	for _, e := range streamParsers {
		if !e.inStreamBOMUndefined {
			continue
		}
		n++
		for i, in := range inputs {
			t.Run(fmt.Sprintf("%s/input%d", e.name, i), func(t *testing.T) {
				runParserEntry(t, e, in, allow)
			})
		}
	}
	if n == 0 {
		t.Fatal("no entry declares inStreamBOMUndefined: nothing was checked")
	}
}

// TestStreamOracles_InStreamBOMExemptionIsNarrow pins the exemption to the one
// entry that needs it and to input that really holds a second mark, so a
// chunk-dependent result on any other input or entry still fails.
func TestStreamOracles_InStreamBOMExemptionIsNarrow(t *testing.T) {
	var names []string
	for _, e := range streamParsers {
		if e.inStreamBOMUndefined {
			names = append(names, e.name)
		}
	}
	if len(names) != 1 || names[0] != "yaml/v4 Decoder.Decode" {
		t.Fatalf("entries exempt for in-stream BOM input = %q, want only the yaml decoder", names)
	}
	for _, s := range streamParsers[0].seeds {
		if hasInStreamBOM([]byte(s)) {
			t.Fatalf("seed %q is exempt from the chunk checks, so it would prove nothing", s)
		}
	}
}
