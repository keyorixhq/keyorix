package libconformance

import (
	"bytes"
	"testing"

	"github.com/digitorus/pkcs7"
)

// TestEncryptUsingPSKRoundTripSeeds runs the round-trip the
// FuzzPKCS7EncryptUsingPSK oracle applies, on its seed inputs, as an ordinary
// test: the oracle must hold for every (content, key) pair the library
// accepts, so a failure here is a wrong oracle and not a fuzz finding.
func TestEncryptUsingPSKRoundTripSeeds(t *testing.T) {
	key8 := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	accepted := 0
	for _, tc := range []struct{ content, key []byte }{
		{[]byte("ls3-encrypt-psk-fuzz-seed"), key8},
		{[]byte{}, key8},
		{[]byte("content"), []byte{}},
		{[]byte("content"), []byte{1, 2, 3}},
		{make([]byte, 1024), key8},
		{[]byte("content"), make([]byte, 16)},
		{[]byte("content"), make([]byte, 32)},
	} {
		env, err := pkcs7.EncryptUsingPSK(tc.content, tc.key)
		if err != nil {
			continue
		}
		accepted++
		p7, err := pkcs7.Parse(env)
		if err != nil {
			t.Fatalf("key len %d: output does not parse: %v", len(tc.key), err)
		}
		got, err := p7.DecryptUsingPSK(tc.key)
		if err != nil {
			t.Fatalf("key len %d: DecryptUsingPSK: %v", len(tc.key), err)
		}
		if !bytes.Equal(got, tc.content) {
			t.Fatalf("key len %d: round trip changed the content", len(tc.key))
		}
	}
	if accepted < 3 {
		t.Fatalf("only %d seeds accepted: the round-trip oracle is barely exercised", accepted)
	}
}
