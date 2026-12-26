package licenseverify

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// setSpareBit returns s with the lowest bit of its last character set. When the
// encoded length leaves spare bits in the last character those bits are zero in the
// canonical encoding, so the result is a different string that a lenient decoder
// maps to exactly the same bytes.
func setSpareBit(t *testing.T, s string) string {
	t.Helper()
	i := strings.IndexByte(b64urlAlphabet, s[len(s)-1])
	if i < 0 {
		t.Fatalf("last char %q is not base64url", s[len(s)-1])
	}
	return s[:len(s)-1] + string(b64urlAlphabet[i|1])
}

// tokenWithSpareBitsInPayload mints a licence whose encoded payload has spare bits
// in its last character (payload length not a multiple of 3).
func tokenWithSpareBitsInPayload(t *testing.T, now time.Time) (string, string, string) {
	t.Helper()
	for i := range 6 {
		token, _ := signed(t, License{
			Licensee: "ACME" + strings.Repeat("x", i), NotAfter: now.Add(time.Hour),
			Features: []string{"airgap_updates"},
		})
		parts := strings.Split(token, ".")
		if len(parts[0])%4 != 0 {
			return token, parts[0], parts[1]
		}
	}
	t.Fatal("could not mint a payload with spare bits")
	return "", "", ""
}

func TestParseToken_RefusesNonCanonicalBase64(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	token, reg := signed(t, License{
		Licensee: "ACME", NotAfter: now.Add(365 * 24 * time.Hour), Features: []string{"airgap_updates"},
	})
	parts := strings.Split(token, ".")
	payloadB, sigB := parts[0], parts[1]

	// The signature part (a JSON signature set) must end in a character with spare bits
	// for the spare-bit case to mean anything.
	if len(sigB)%4 == 0 {
		t.Fatalf("signature part length %d leaves no spare bits", len(sigB))
	}

	if st := Evaluate(token, reg, "", now, time.Hour); st.State != StateActive {
		t.Fatalf("canonical token must verify, got %s (%s)", st.State, st.Reason)
	}

	cases := map[string]string{
		"signature spare bits": payloadB + "." + setSpareBit(t, sigB),
		"signature padding":    payloadB + "." + sigB + "==",
		"payload padding":      payloadB + "=." + sigB,
	}
	if len(payloadB)%4 != 0 {
		cases["payload spare bits"] = setSpareBit(t, payloadB) + "." + sigB
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parseToken(tok); err == nil {
				t.Fatal("parseToken accepted a non-canonical encoding")
			}
			if st := Evaluate(tok, reg, "", now, time.Hour); st.Grants() {
				t.Fatalf("non-canonical token granted features: state=%s", st.State)
			}
		})
	}

	// Sanity: the signature variant decodes to the same bytes under the lenient
	// decoder, i.e. the case really is a malleable twin and not just corrupt.
	lenient, err := base64.RawURLEncoding.DecodeString(setSpareBit(t, sigB))
	if err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	canon, _ := base64.RawURLEncoding.DecodeString(sigB)
	if !bytes.Equal(lenient, canon) {
		t.Fatal("spare-bit variant is not a malleable twin; the test proves nothing")
	}
}

// TestParseToken_RefusesPayloadSpareBits covers the payload half when the first
// minted licence happened to have a payload whose length is a multiple of 3.
func TestParseToken_RefusesPayloadSpareBits(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	token, payloadB, sigB := tokenWithSpareBitsInPayload(t, now)
	if _, _, err := parseToken(token); err != nil {
		t.Fatalf("canonical token must parse: %v", err)
	}
	twin := setSpareBit(t, payloadB) + "." + sigB
	lenient, err := base64.RawURLEncoding.DecodeString(setSpareBit(t, payloadB))
	if err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	canon, _ := base64.RawURLEncoding.DecodeString(payloadB)
	if !bytes.Equal(lenient, canon) {
		t.Fatal("payload twin is not malleable; the test proves nothing")
	}
	if _, _, err := parseToken(twin); err == nil {
		t.Fatal("parseToken accepted a payload with non-zero trailing bits")
	}
}
