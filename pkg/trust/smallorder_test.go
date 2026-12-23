package trust

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRegistry_AddRefusesIdentityPointKey is the TRUST-AUDIT-1 section 2 experiment as a
// regression test. crypto/ed25519 accepts the identity point (encoding 01 00..00) as a public
// key, and under it the signature R = base point, S = 1 verifies for every message: [1]B ==
// B + [k]identity. A key list carrying that "key" would let anyone forge an update bundle or a
// license. KeyRegistry.Add must refuse the key, so nothing verifies under it.
func TestRegistry_AddRefusesIdentityPointKey(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	basePoint := append([]byte{0x58}, bytes.Repeat([]byte{0x66}, 31)...)
	scalarOne := make([]byte, 32)
	scalarOne[0] = 1
	forged := append(append([]byte{}, basePoint...), scalarOne...)
	msg := []byte("a manifest nobody signed")

	// Precondition: the forgery is real at the crypto/ed25519 level, so the refusal below is
	// what stands between this key and an accepted artifact.
	require.True(t, ed25519.Verify(ed25519.PublicKey(identity), msg, forged),
		"crypto/ed25519 no longer accepts the identity-point forgery; re-check what this test proves")

	r := NewRegistry()
	err := r.Add(PurposeUpdate, "upd-identity", ed25519.PublicKey(identity))
	require.Error(t, err, "Add must refuse the identity point as a trusted key")
	require.Error(t, r.Verify(PurposeUpdate, "upd-identity", msg, forged),
		"a signature nobody made must not verify")
}
