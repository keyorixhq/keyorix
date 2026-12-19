package wycheproof

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// weakKeyInput is a hand-built pub||sig||msg: the identity point as public key, the base
// point as R and S = 1. crypto/ed25519 accepts it for any message; pkg/trust refuses the key.
func weakKeyInput() (pub, sig, msg []byte) {
	pub = append([]byte{0x01}, make([]byte, 31)...)
	r := append([]byte{0x58}, bytes.Repeat([]byte{0x66}, 31)...)
	s := append([]byte{0x01}, make([]byte, 31)...)
	return pub, append(r, s...), []byte("any message")
}

// TestEdOracleSmallOrderKeyIsAnIntendedDifference pins the shape of the differential oracle:
// a key the registry refuses on Add must not fail the stdlib comparison, while a real
// disagreement on an ordinary key still must.
func TestEdOracleSmallOrderKeyIsAnIntendedDifference(t *testing.T) {
	pub, sig, msg := weakKeyInput()
	if !stdlibEdVerify(pub, msg, sig) {
		t.Fatal("premise: crypto/ed25519 must accept the small-order key input")
	}
	if keyorixEdVerify(pub, msg, sig) {
		t.Fatal("pkg/trust must refuse the small-order key")
	}
	if why := edOracleMismatch(pub, msg, sig); why != "" {
		t.Fatalf("oracle reports a mismatch on the intended difference: %s", why)
	}

	// Control: an ordinary key still goes through the stdlib comparison and agrees.
	priv := ed25519.NewKeyFromSeed(fixedBytes(ed25519.SeedSize, 9))
	okPub, _ := priv.Public().(ed25519.PublicKey)
	okSig := ed25519.Sign(priv, msg)
	if why := edOracleMismatch(okPub, msg, okSig); why != "" {
		t.Fatalf("oracle mismatch on a valid signature: %s", why)
	}
	bad := clone(okSig)
	bad[0] ^= 1
	if why := edOracleMismatch(okPub, msg, bad); why != "" {
		t.Fatalf("oracle mismatch on a rejected signature: %s", why)
	}
}
