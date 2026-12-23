// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

// Package dict is a token decoder for the native Go fuzzing engine.
//
// The native engine has no dictionary mutator and no input-to-comparison
// mapping (libFuzzer's -dict and CMPLOG / AFL++'s cmplog). A harness that
// guards a block behind a 4-byte magic or a string prefix therefore waits for
// random byte mutations to hit the exact value. Dict moves that search into
// the index space: the fuzz input selects words from a dictionary, so changing
// one input byte swaps a whole token, at the engine's full speed.
//
// Decoding: the input is read as a sequence of indexes. An index below Len()
// emits that token; any other index falls through and its raw bytes are
// emitted unchanged, so the engine can still reach every byte string. Two
// index encodings exist: ByteIndex (one byte per index; best for up to a few
// dozen tokens, and raw bytes >= Len() pass through) and VarintIndex (an
// unsigned LEB128 varint per index, for larger dictionaries).
//
// The oracle never sees the encoding: wrap the harness body with Wrap and it
// receives the decoded bytes. Nothing here imports testing.
package dict

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mode is the index encoding of the fuzz input.
type Mode int

const (
	// ByteIndex reads one byte per index. Tokens past index 255 are unreachable.
	ByteIndex Mode = iota
	// VarintIndex reads one unsigned varint (encoding/binary.Uvarint) per index.
	VarintIndex
)

// Dict is an immutable, ordered token list. The zero value decodes every
// input to itself.
type Dict struct {
	mode   Mode
	tokens [][]byte
}

// New returns a dictionary over tokens in the given order. Empty tokens and
// later duplicates are dropped so every index names a distinct, non-empty word.
// The token bytes are copied.
func New(mode Mode, tokens ...[]byte) *Dict {
	d := &Dict{mode: mode}
	seen := map[string]bool{}
	for _, t := range tokens {
		if len(t) == 0 || seen[string(t)] {
			continue
		}
		seen[string(t)] = true
		d.tokens = append(d.tokens, bytes.Clone(t))
	}
	return d
}

// FromStrings is New over string tokens.
func FromStrings(mode Mode, tokens ...string) *Dict {
	bs := make([][]byte, len(tokens))
	for i, t := range tokens {
		bs[i] = []byte(t)
	}
	return New(mode, bs...)
}

// Len is the number of tokens.
func (d *Dict) Len() int {
	if d == nil {
		return 0
	}
	return len(d.tokens)
}

// Token returns token i (shared, do not modify).
func (d *Dict) Token(i int) []byte { return d.tokens[i] }

// Decode maps a fuzz input to the bytes the harness under test receives.
// It is deterministic, never panics and allocates one output buffer.
func (d *Dict) Decode(in []byte) []byte {
	if d.Len() == 0 {
		return bytes.Clone(in)
	}
	out := make([]byte, 0, len(in)*2)
	for len(in) > 0 {
		var idx uint64
		var n int
		switch d.mode {
		case VarintIndex:
			idx, n = binary.Uvarint(in)
			if n <= 0 { // truncated or overflowing varint: the rest is raw
				return append(out, in...)
			}
		default:
			idx, n = uint64(in[0]), 1
		}
		if idx < uint64(len(d.tokens)) {
			out = append(out, d.tokens[idx]...)
		} else {
			out = append(out, in[:n]...)
		}
		in = in[n:]
	}
	return out
}

// ErrNotRepresentable is returned by Encode for raw bytes that Decode would
// read as a token index.
var ErrNotRepresentable = errors.New("dict: raw bytes would decode as a token index")

// Encode builds a fuzz input whose Decode is the concatenation of parts: a part
// equal to a token becomes its index, any other part is kept raw. Use it to turn
// existing seeds into Dict-shaped seeds. A raw byte that Decode would read as an
// index makes the seed unrepresentable (ByteIndex: a byte below Len(); keep such
// seeds as plain raw seeds instead).
func (d *Dict) Encode(parts ...[]byte) ([]byte, error) {
	index := map[string]int{}
	for i, t := range d.tokens {
		index[string(t)] = i
	}
	var out []byte
	for _, p := range parts {
		if i, ok := index[string(p)]; ok {
			if d.mode == VarintIndex {
				out = binary.AppendUvarint(out, uint64(i))
			} else if i < 256 {
				out = append(out, byte(i))
			} else {
				return nil, fmt.Errorf("dict: token %d unreachable in ByteIndex mode", i)
			}
			continue
		}
		for rest := p; len(rest) > 0; {
			var idx uint64
			n := 1
			if d.mode == VarintIndex {
				idx, n = binary.Uvarint(rest)
				if n <= 0 {
					out = append(out, rest...)
					break
				}
			} else {
				idx = uint64(rest[0])
			}
			if idx < uint64(len(d.tokens)) {
				return nil, ErrNotRepresentable
			}
			out = append(out, rest[:n]...)
			rest = rest[n:]
		}
	}
	return out, nil
}

// Wrap adapts a harness body that takes the decoded bytes into one that takes
// the raw fuzz input: f.Fuzz(dict.Wrap(d, func(t *testing.T, data []byte) {...})).
// The body and its oracle stay unchanged.
func Wrap[T any](d *Dict, body func(T, []byte)) func(T, []byte) {
	return func(t T, in []byte) { body(t, d.Decode(in)) }
}

// Dictionary file format: one token per line, UTF-8. A line is the token
// verbatim unless it starts with a double quote, in which case it is a Go
// quoted string (strconv.Unquote). Blank lines and lines starting with '#'
// are ignored. Write quotes every token that would not survive verbatim.

// needsQuote reports whether a token must be written as a Go quoted string.
func needsQuote(t []byte) bool {
	if len(t) == 0 || t[0] == '"' || t[0] == '#' || !utf8.Valid(t) {
		return true
	}
	s := string(t)
	if strings.TrimSpace(s) != s {
		return true
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return true
		}
	}
	return false
}

// FormatToken renders one dictionary line (without the newline).
func FormatToken(t []byte) string {
	if needsQuote(t) {
		return strconv.Quote(string(t))
	}
	return string(t)
}

// Write writes tokens in the dictionary file format, in the given order.
func Write(w io.Writer, tokens [][]byte) error {
	bw := bufio.NewWriter(w)
	for _, t := range tokens {
		if _, err := bw.WriteString(FormatToken(t) + "\n"); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// Parse reads a dictionary file. A malformed quoted line is an error naming
// its line number.
func Parse(r io.Reader) ([][]byte, error) {
	var out [][]byte
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for line := 1; sc.Scan(); line++ {
		s := sc.Text()
		if strings.TrimSpace(s) == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, `"`) {
			u, err := strconv.Unquote(s)
			if err != nil {
				return nil, fmt.Errorf("dict: line %d: bad quoted token: %w", line, err)
			}
			s = u
		}
		out = append(out, []byte(s))
	}
	return out, sc.Err()
}

// Load reads a dictionary file from fsys, e.g.
// dict.Load(dict.ByteIndex, os.DirFS("testdata"), "magic.dict").
func Load(mode Mode, fsys fs.FS, name string) (*Dict, error) {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	toks, err := Parse(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return New(mode, toks...), nil
}

// MustLoad is Load for package-level harness variables; it panics on error.
func MustLoad(mode Mode, fsys fs.FS, name string) *Dict {
	d, err := Load(mode, fsys, name)
	if err != nil {
		panic(err)
	}
	return d
}
