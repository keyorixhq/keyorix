package trust

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRegistry_AddRefusesLookAlikeKeyID (T-16): a key-id that differs from a trusted one only by
// ASCII case, o/0 or i/l/1 is refused, for the same and for the other purpose.
func TestRegistry_AddRefusesLookAlikeKeyID(t *testing.T) {
	for _, c := range []struct{ first, second string }{
		{"update-2026", "update-2O26"},
		{"upd-a", "UPD-A"},
		{"upd-l", "upd-1"},
		{"upd-i", "upd-l"},
	} {
		for _, second := range []Purpose{PurposeUpdate, PurposeLicense} {
			pub1, _, err := GenerateKey()
			require.NoError(t, err)
			pub2, _, err := GenerateKey()
			require.NoError(t, err)
			r := NewRegistry()
			require.NoError(t, r.Add(PurposeUpdate, c.first, pub1))
			assert.ErrorIs(t, r.Add(second, c.second, pub2), ErrDuplicateKeyID, "%s after %s (%s)", c.second, c.first, second)
		}
	}
}

// TestRegistry_AddRefusesBadKeyID (T-16): the key-id has the release gate's shape; a non-ASCII
// look-alike letter, a leading dot or a 65th character is refused.
func TestRegistry_AddRefusesBadKeyID(t *testing.T) {
	for _, id := range []string{"upd-2026-а", "upd-é", ".upd", "-upd", "upd 2026", "upd/1", "u" + strings.Repeat("p", 64)} {
		pub, _, err := GenerateKey()
		require.NoError(t, err)
		assert.ErrorIs(t, NewRegistry().Add(PurposeUpdate, id, pub), ErrBadKeyID, "%q", id)
	}
	pub, _, err := GenerateKey()
	require.NoError(t, err)
	assert.NoError(t, NewRegistry().Add(PurposeUpdate, "u"+strings.Repeat("p", 63), pub), "64 characters is the limit")
}

// TestRegistry_AddSameKeySameIDOtherPurposeIsKeyReuse: the same key under the same key-id for
// both purposes reports the reused key, the more specific of the two refusals.
func TestRegistry_AddSameKeySameIDOtherPurposeIsKeyReuse(t *testing.T) {
	pub, _, err := GenerateKey()
	require.NoError(t, err)
	r := NewRegistry()
	require.NoError(t, r.Add(PurposeUpdate, "k1", pub))
	assert.ErrorIs(t, r.Add(PurposeLicense, "k1", pub), ErrKeyReusedAcrossPurposes)
}

// TestParseKeySpec_CanonicalBase64Only (T-16): one key has one spelling. Set padding bits,
// missing padding, an embedded CR or LF (skipped by every base64 decoder in encoding/base64)
// and blanks inside the entry are refused.
func TestParseKeySpec_CanonicalBase64Only(t *testing.T) {
	const k = "Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="
	_, err := parseKeySpec("upd=" + k)
	require.NoError(t, err)
	for _, bad := range []string{
		"upd=" + k[:42] + "N=",
		"upd=" + k[:43],
		"upd=" + k[:20] + "\r\n" + k[20:],
		"upd = " + k,
		"upd= " + k,
		"upd=" + k + " @2999-12-31",
	} {
		_, err := parseKeySpec(bad)
		assert.Error(t, err, "%q", bad)
	}
}
