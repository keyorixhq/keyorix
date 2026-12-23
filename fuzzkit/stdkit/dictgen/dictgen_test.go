// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package dictgen_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/fuzzkit/stdkit/dict"
	"github.com/keyorixhq/keyorix/fuzzkit/stdkit/dictgen"
	"github.com/keyorixhq/keyorix/fuzzkit/stdkit/dictgen/internal/magicpkg"
)

const synth = "internal/magicpkg"

func generate(t *testing.T, opt dictgen.Options) dictgen.Result {
	t.Helper()
	res, err := dictgen.Generate(synth, false, opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func find(res dictgen.Result, v string) (dictgen.Token, bool) {
	for _, tk := range res.Tokens {
		if string(tk.Value) == v {
			return tk, true
		}
	}
	return dictgen.Token{}, false
}

func TestGenerate_CollectsEverySiteKind(t *testing.T) {
	res := generate(t, dictgen.Options{})
	if res.Files != 1 {
		t.Fatalf("files = %d, want 1", res.Files)
	}
	want := map[string]string{
		"KXKS":       "cmp",                    // byte-array var, resolved through the identifier
		"\x01":       "cmp",                    // const version byte
		"5":          "cmp",                    // integer: decimal text
		"\x05":       "cmp",                    // integer: one byte
		"secret-v2:": "call:strings.HasPrefix", // const through a matcher call
		"PING":       "call:bytes.Equal",       // []byte("...") conversion
		"alpha":      "case",
		"/v1/health": "mapkey",
	}
	for v, kind := range want {
		tk, ok := find(res, v)
		if !ok {
			t.Errorf("token %q not collected", v)
			continue
		}
		if !slices.ContainsFunc(tk.Sites, func(s dictgen.Site) bool { return s.Kind == kind }) {
			t.Errorf("token %q: sites %v, want a %q site", v, tk.Sites, kind)
		}
		for _, s := range tk.Sites {
			if !strings.HasPrefix(s.Pos, "magic.go:") {
				t.Errorf("token %q: position %q not relative to the walk root", v, s.Pos)
			}
		}
	}
	if !slices.IsSortedFunc(res.Tokens, func(a, b dictgen.Token) int { return bytes.Compare(a.Value, b.Value) }) {
		t.Error("tokens not sorted")
	}
}

func TestGenerate_DeterministicOutput(t *testing.T) {
	var a, b, da, db bytes.Buffer
	for _, out := range []struct{ side, dic *bytes.Buffer }{{&a, &da}, {&b, &db}} {
		res := generate(t, dictgen.Options{})
		if err := dictgen.WriteSidecar(out.side, res); err != nil {
			t.Fatal(err)
		}
		if err := dict.Write(out.dic, res.Values()); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) || !bytes.Equal(da.Bytes(), db.Bytes()) {
		t.Fatal("two runs differ")
	}
	if !strings.Contains(a.String(), "\"KXKS\"\tcmp\tmagic.go:") {
		t.Errorf("sidecar has no KXKS site line:\n%s", a.String())
	}
	toks, err := dict.Parse(&da)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(toks, generate(t, dictgen.Options{}).Values(), bytes.Equal) {
		t.Error("dictionary file does not round-trip")
	}
}

func TestGenerate_Caps(t *testing.T) {
	full := generate(t, dictgen.Options{})
	capped := generate(t, dictgen.Options{MaxTokens: 3})
	if len(capped.Tokens) != 3 || capped.Dropped != len(full.Tokens)-3 {
		t.Errorf("MaxTokens=3: got %d tokens, dropped %d (full %d)", len(capped.Tokens), capped.Dropped, len(full.Tokens))
	}
	short := generate(t, dictgen.Options{MaxLen: 4})
	if _, ok := find(short, "secret-v2:"); ok || short.TooLong == 0 {
		t.Errorf("MaxLen=4 kept a 10-byte token (tooLong=%d)", short.TooLong)
	}
	if _, ok := find(short, "KXKS"); !ok {
		t.Error("MaxLen=4 dropped the 4-byte magic")
	}
}

// TestDict_ReachesGuardedBlocksWithShortInputs is the point of the pair: with
// the generated dictionary, a two-byte fuzz input reaches the block behind the
// 4-byte magic and version byte, and a one-index input plus one raw byte
// reaches the prefix block. The same bytes without the dictionary reach
// nothing. (A unit test, not a fuzz campaign: it shows the decoder delivers
// the tokens, not how fast an engine finds the indexes.)
func TestDict_ReachesGuardedBlocksWithShortInputs(t *testing.T) {
	res := generate(t, dictgen.Options{})
	d := dict.New(dict.ByteIndex, res.Values()...)
	idx := func(v string) byte {
		for i := range d.Len() {
			if string(d.Token(i)) == v {
				return byte(i)
			}
		}
		t.Fatalf("token %q not in dictionary", v)
		return 0
	}
	cases := []struct {
		in   []byte
		want string
	}{
		{[]byte{idx("KXKS"), idx("\x01")}, "magic"},
		{[]byte{idx("secret-v2:"), 'z'}, "prefix"},
		{[]byte{idx("PING")}, "ping"},
	}
	for _, c := range cases {
		if got := magicpkg.Reach(d.Decode(c.in)); got != c.want {
			t.Errorf("Reach(Decode(%v)) = %q, want %q", c.in, got, c.want)
		}
		if got := magicpkg.Reach(c.in); got != "" {
			t.Errorf("raw input %v already reaches %q; the test proves nothing", c.in, got)
		}
	}
}
