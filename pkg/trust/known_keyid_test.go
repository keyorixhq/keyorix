package trust

import (
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRegistry_AddRefusesKnownKeyID (T-16): Add with a key-id the registry already trusts used
// to replace the key silently; a second entry under the same id must be refused instead, and the
// first key must stay trusted.
func TestRegistry_AddRefusesKnownKeyID(t *testing.T) {
	pub1, priv1, err := GenerateKey()
	require.NoError(t, err)
	pub2, _, err := GenerateKey()
	require.NoError(t, err)

	r := NewRegistry()
	require.NoError(t, r.Add(PurposeUpdate, "upd-2026", pub1))
	require.Error(t, r.Add(PurposeUpdate, "upd-2026", pub2), "a second key under a trusted key-id")
	msg := []byte("m")
	assert.NoError(t, r.Verify(PurposeUpdate, "upd-2026", msg, ed25519.Sign(priv1, msg)), "the first key stays")
}
