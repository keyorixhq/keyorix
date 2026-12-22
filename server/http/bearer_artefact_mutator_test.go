// bearer_artefact_mutator_test.go — KBEARER-1: the mutator half of the bearer
// artefact oracle (docs/fuzzing/bearer-artefacts.md).
//
// bearerMutations derives, from one issued artefact value, the copies a
// verifier must refuse: byte and bit flips, truncation at every position,
// appended bytes, case changes, base64 alphabet and padding variants, one and
// two rounds of percent-encoding, whitespace and NUL insertion, and a splice
// with a second artefact of the same kind. It is pure (no server, no clock),
// so its own test below pins the families and counts.
//
// What it does NOT do: it knows nothing about acceptance. Whether a copy is a
// transport-level equivalent of the original (trailing header whitespace, a
// percent-encoded path segment) is decided by the sender, from what the server
// side actually parses, never from the mutation's name.
package http

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bearerMutation is one derived copy and the family it came from.
type bearerMutation struct {
	Family string
	Name   string
	Value  string
}

// bearerShortToken is the length up to which every bit of every byte is
// flipped; a longer token is flipped at every byte (one rotating bit), plus all
// eight bits of the first and last bearerEdgeBytes bytes, where prefixes and
// trailing-byte defects live.
const (
	bearerShortToken = 48
	bearerEdgeBytes  = 8
)

var bearerAppendSuffixes = []string{"A", "0", "=", "-", "_", "+", "/", "%", " ", "\t", "\x00", "\x7f", "\xff", ".", "00", "AAAA"}

var bearerInsertions = []string{" ", "\t", "\x00", "\r\n", " "}

// bearerMutations returns every mutation of tok. peer is a second artefact of
// the same kind (may be empty: no splice family). The result is deterministic,
// deduplicated and never contains tok itself.
func bearerMutations(tok, peer string) []bearerMutation {
	var out []bearerMutation
	seen := map[string]bool{tok: true}
	add := func(family, name, v string) {
		if seen[v] {
			return
		}
		seen[v] = true
		out = append(out, bearerMutation{family, name, v})
	}
	n := len(tok)

	// 1. bit flips
	for i := range n {
		bits := []int{i % 8}
		if n <= bearerShortToken || i < bearerEdgeBytes || i >= n-bearerEdgeBytes {
			bits = []int{0, 1, 2, 3, 4, 5, 6, 7}
		}
		for _, b := range bits {
			add("bitflip", fmt.Sprintf("byte%d/bit%d", i, b), tok[:i]+string([]byte{tok[i] ^ 1<<b})+tok[i+1:])
		}
	}
	// 2. truncation at every position (0 .. n-1)
	for i := range n {
		add("truncate", fmt.Sprintf("keep%d", i), tok[:i])
	}
	// 3. append
	for _, s := range bearerAppendSuffixes {
		add("append", fmt.Sprintf("%q", s), tok+s)
	}
	// 4. case
	add("case", "upper", strings.ToUpper(tok))
	add("case", "lower", strings.ToLower(tok))
	add("case", "swap", swapCase(tok))
	for i := range n {
		if c := tok[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			if n <= bearerShortToken || i < bearerEdgeBytes || i >= n-bearerEdgeBytes || i%5 == 0 {
				add("case", fmt.Sprintf("byte%d", i), tok[:i]+string([]byte{c ^ 0x20})+tok[i+1:])
			}
		}
	}
	// 5. base64 alphabet and padding variants, of the body and of the whole value
	for _, v := range base64Variants(tok) {
		add("base64", v.name, v.val)
	}
	// 6. percent-encoding
	add("urlenc", "all", percentAll(tok))
	add("urlenc", "first", percentAll(tok[:1])+tok[1:])
	add("urlenc", "last", tok[:n-1]+percentAll(tok[n-1:]))
	add("urlenc", "pathescape", url.PathEscape(tok))
	add("urlenc", "queryescape", url.QueryEscape(tok))
	add("urlenc", "double", percentAll(percentAll(tok)))
	add("urlenc", "double-first", percentAll(percentAll(tok[:1]))+tok[1:])
	// 7. whitespace / NUL
	for _, s := range bearerInsertions {
		add("insert", fmt.Sprintf("%q/front", s), s+tok)
		add("insert", fmt.Sprintf("%q/back", s), tok+s)
		add("insert", fmt.Sprintf("%q/middle", s), tok[:n/2]+s+tok[n/2:])
	}
	// 8. splice with a peer
	if peer != "" && peer != tok {
		for _, cut := range []int{n / 2, len(peer) / 2} {
			if cut <= len(tok) && cut <= len(peer) {
				add("splice", fmt.Sprintf("self[:%d]+peer[%d:]", cut, cut), tok[:cut]+peer[cut:])
				add("splice", fmt.Sprintf("peer[:%d]+self[%d:]", cut, cut), peer[:cut]+tok[cut:])
			}
		}
		add("splice", "last-half-peer", tok[:n-n/4]+peer[len(peer)-len(peer)/4:])
	}
	// 9. structural
	add("structural", "empty", "")
	add("structural", "doubled", tok+tok)
	add("structural", "reversed", reverseString(tok))
	return out
}

type namedVariant struct{ name, val string }

// base64Variants re-expresses tok under the other base64 spellings. Every form
// produced differs from tok as a string; whether the format defines any of
// them as equivalent is a question for the format's row in the doc (none do).
func base64Variants(tok string) []namedVariant {
	var out []namedVariant
	prefix, body := "", tok
	if i := strings.LastIndex(tok, "_"); i >= 0 && strings.HasPrefix(tok, "kx_") {
		prefix, body = tok[:i+1], tok[i+1:]
	}
	if raw, err := base64.RawURLEncoding.DecodeString(body); err == nil {
		out = append(out,
			namedVariant{"url-padded", prefix + base64.URLEncoding.EncodeToString(raw)},
			namedVariant{"std-raw", prefix + base64.RawStdEncoding.EncodeToString(raw)},
			namedVariant{"std-padded", prefix + base64.StdEncoding.EncodeToString(raw)},
			namedVariant{"hex-of-bytes", prefix + hex.EncodeToString(raw)})
	}
	if raw, err := hex.DecodeString(body); err == nil {
		out = append(out,
			namedVariant{"b64url-of-hex-bytes", prefix + base64.RawURLEncoding.EncodeToString(raw)},
			namedVariant{"b64std-of-hex-bytes", prefix + base64.StdEncoding.EncodeToString(raw)})
	}
	// the whole value as base64 text, and the body with padding appended
	out = append(out,
		namedVariant{"whole-b64url", base64.RawURLEncoding.EncodeToString([]byte(tok))},
		namedVariant{"whole-b64std", base64.StdEncoding.EncodeToString([]byte(tok))},
		namedVariant{"pad1", tok + "="},
		namedVariant{"pad2", tok + "=="},
		namedVariant{"alphabet-swap", strings.NewReplacer("-", "+", "_", "/", "+", "-", "/", "_").Replace(tok)})
	return out
}

func swapCase(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

func percentAll(s string) string {
	var sb strings.Builder
	for i := range len(s) {
		fmt.Fprintf(&sb, "%%%02X", s[i])
	}
	return sb.String()
}

func reverseString(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// TestBearerMutator_Families pins what the mutator produces so a later edit
// cannot silently drop a family: a mutator that quietly yields fewer copies
// makes every oracle built on it weaker without failing anything.
func TestBearerMutator_Families(t *testing.T) {
	long50 := "kx_pat_" + strings.Repeat("Ab3_-", 8) + "Zz9" // 50 bytes: "long" branch
	muts := bearerMutations(long50, "kx_pat_"+strings.Repeat("Qw7-_", 8)+"Yy1")
	fam := map[string]int{}
	seen := map[string]bool{}
	for _, m := range muts {
		fam[m.Family]++
		assert.NotEqual(t, long50, m.Value, "%s/%s equals the original", m.Family, m.Name)
		assert.False(t, seen[m.Value], "duplicate value from %s/%s", m.Family, m.Name)
		seen[m.Value] = true
	}
	for _, f := range []string{"bitflip", "truncate", "append", "case", "base64", "urlenc", "insert", "splice", "structural"} {
		assert.Positive(t, fam[f], "family %s produced nothing", f)
	}
	// truncation covers every length 0..n-1 exactly once (an empty copy included)
	assert.Equal(t, len(long50), fam["truncate"], "truncate must hit every position")

	// a short token gets every bit of every byte
	tok := "abcdefgh12345678"
	n := 0
	for _, m := range bearerMutations(tok, "") {
		if m.Family == "bitflip" {
			n++
		}
	}
	assert.Equal(t, len(tok)*8, n)

	// the last byte, flipped bit by bit, is always among the mutations
	long := "kx_pat_" + strings.Repeat("a", 43)
	got := map[string]bool{}
	for _, m := range bearerMutations(long, "") {
		got[m.Value] = true
	}
	for b := range 8 {
		require.True(t, got[long[:len(long)-1]+string([]byte{long[len(long)-1] ^ 1<<b})], "last byte bit %d", b)
	}
	d, err := url.PathUnescape(percentAll("kx_pat_"))
	require.NoError(t, err)
	assert.Equal(t, "kx_pat_", d)
}
