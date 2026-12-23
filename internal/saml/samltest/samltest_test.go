package samltest

import "testing"

// The IdP fixture key must not fall back to 2048 bits (code scanning
// go/weak-crypto-key #1518/#1519 closure).
func TestNewIdPFixture_KeyAtLeast3072Bits(t *testing.T) {
	f, err := NewIdPFixture("https://idp.example.test")
	if err != nil {
		t.Fatalf("NewIdPFixture: %v", err)
	}
	if got := f.Key.N.BitLen(); got < 3072 {
		t.Fatalf("IdP fixture RSA key is %d bits, want >= 3072", got)
	}
}
