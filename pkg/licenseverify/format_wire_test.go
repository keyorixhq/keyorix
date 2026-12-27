package licenseverify

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// wireToken returns a token over the exact payload bytes in the shape this package's own
// Issue writes: the format-1 signature set, or the bare 64-byte signature of the pre-format
// code. legacy reports the second, whose payload names its key in key_id. Only the public
// API is used, so the test below also runs against the pre-format package.
func wireToken(t *testing.T, priv ed25519.PrivateKey, keyID, payload string) (token string, legacy bool) {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	probe, err := Issue(License{Licensee: "probe", IssuedAt: at, NotAfter: at.Add(time.Hour), KeyID: keyID}, priv)
	require.NoError(t, err)
	_, probeSig, ok := strings.Cut(probe, ".")
	require.True(t, ok)
	probeRaw, err := base64.RawURLEncoding.DecodeString(probeSig)
	require.NoError(t, err)
	raw := ed25519.Sign(priv, []byte(payload))
	sig := fmt.Appendf(nil, `{"format":1,"signatures":[{"alg":"ed25519","key_id":%q,"sig":%q}]}`,
		keyID, base64.StdEncoding.EncodeToString(raw))
	if len(probeRaw) == ed25519.SignatureSize {
		sig, legacy = raw, true
	}
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(sig), legacy
}

// TestEvaluate_StrictPayloadOnTheWire: a validly signed licence payload with an unknown
// format, an unknown field, a repeated field, a case-folded name, trailing data or no
// issued_at is invalid and grants nothing. Before format 1 every case was active.
func TestEvaluate_StrictPayloadOnTheWire(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeLicense, "lic-1", pub))
	_, legacy := wireToken(t, priv, "lic-1", "{}")
	head := `{"format":1,`
	if legacy {
		head += `"key_id":"lic-1",`
	}
	valid := head + `"licensee":"Acme","features":["airgap_updates"],"issued_at":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}`
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	evaluate := func(payload string) Status {
		tok, _ := wireToken(t, priv, "lic-1", payload)
		return Evaluate(tok, reg, "", now, 0)
	}
	st := evaluate(valid)
	require.Equal(t, StateActive, st.State, st.Reason)

	cases := map[string]string{
		"format 2":           strings.Replace(valid, `"format":1`, `"format":2`, 1),
		"unknown field":      strings.Replace(valid, `"licensee"`, `"max_seats_override":0,"licensee"`, 1),
		"repeated not_after": strings.Replace(valid, `"not_after"`, `"not_after":"2099-01-01T00:00:00Z","not_after"`, 1),
		"case-folded name":   strings.Replace(valid, `"features"`, `"Features"`, 1),
		"trailing data":      valid + ` {}`,
		"no issued_at":       strings.Replace(valid, `"issued_at":"2026-01-01T00:00:00Z",`, ``, 1),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			st := evaluate(payload)
			require.Equal(t, StateInvalid, st.State, "a validly signed but malformed payload was %s", st.State)
			require.False(t, st.HasFeature(FeatureAirgapUpdates))
		})
	}
}
