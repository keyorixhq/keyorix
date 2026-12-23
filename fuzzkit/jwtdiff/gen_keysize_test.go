package jwtdiff

import "testing"

// The differential fuzzer's RSA keys must not fall back to 2048 bits (code
// scanning go/weak-crypto-key #1517 closure).
func TestFuzzRSAKeysAtLeast3072Bits(t *testing.T) {
	for name, bits := range map[string]int{
		"rsaKey":      rsaKey.N.BitLen(),
		"attackerRSA": attackerRSA.N.BitLen(),
	} {
		if bits < 3072 {
			t.Errorf("%s is %d bits, want >= 3072", name, bits)
		}
	}
}
