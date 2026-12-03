package bundleverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

// FuzzParsePrivateKeyPEM fuzzes ParsePrivateKeyPEM, which turns PEM bytes into the
// ed25519 signing key used to sign air-gap bundles. The input is operator-supplied
// key material rather than a live attacker channel, but PEM/x509 (PKCS#8) parsing
// of malformed bytes is a classic panic/OOB surface, and a corrupt or truncated
// key file must fail cleanly at startup, not crash the signer.
//
// Invariants: (a) never panics; (b) on error the returned key is nil (never a
// usable-looking but wrong key); (c) on success the key is exactly
// ed25519.PrivateKeySize bytes, so a caller can sign with it without a length
// check. A valid generated key is seeded so the success path is exercised.
func FuzzParsePrivateKeyPEM(f *testing.F) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		f.Fatal(err)
	}
	validPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	// Valid PKCS#8 keys of other algorithms: a signing key that is not ed25519 must be
	// refused, not returned as a zero or truncated key.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		f.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		f.Fatal(err)
	}

	seeds := [][]byte{
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}),
		nil,
		[]byte(""),
		[]byte("not pem at all"),
		[]byte("-----BEGIN PRIVATE KEY-----\nbm90IGJhc2U2NA==\n-----END PRIVATE KEY-----\n"), // PEM, garbage body
		[]byte("-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n"),                   // empty body
		validPEM,                              // genuine ed25519 PKCS#8 key
		validPEM[:len(validPEM)-20],           // truncated valid key
		append([]byte("junk\n"), validPEM...), // leading junk before the block
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		var key ed25519.PrivateKey
		var perr error
		fuzzutil.Guard(t.Fatalf, "ParsePrivateKeyPEM", func() {
			key, perr = ParsePrivateKeyPEM(b)
		})
		if bytes.Equal(b, validPEM) && (perr != nil || !key.Equal(priv)) {
			t.Fatalf("the genuine ed25519 key did not parse back to itself: %v", perr)
		}
		if perr != nil {
			if key != nil {
				t.Fatalf("ParsePrivateKeyPEM returned an error but a non-nil key (len=%d) for %q: %v", len(key), b, perr)
			}
			return
		}
		if len(key) != ed25519.PrivateKeySize {
			t.Fatalf("ParsePrivateKeyPEM returned a key of length %d, want %d, for %q", len(key), ed25519.PrivateKeySize, b)
		}
	})
}
