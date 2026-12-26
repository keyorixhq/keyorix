package licenseverify

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

const fmtValidPayload = `{"format":1,"licensee":"Acme","plan":"p","features":["airgap_updates"],` +
	`"issued_at":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}`

var fmtNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

// rawToken signs the exact payload bytes with every sig and renders the token.
func rawToken(t *testing.T, payload string, sigs ...trust.Signature) string {
	t.Helper()
	set, err := trust.MarshalSignatureSet(sigs...)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(set)
}

// TestEvaluate_PayloadFormatIsStrict: every payload below is validly signed by a trusted
// key, so an invalid verdict can only come from the format check. Before format 1 the
// payload was decoded leniently and all of these granted.
func TestEvaluate_PayloadFormatIsStrict(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeLicense, "lic-1", pub))
	token := func(p string) string {
		return rawToken(t, p, trust.NewEd25519Signature("lic-1", ed25519.Sign(priv, []byte(p))))
	}

	st := Evaluate(token(fmtValidPayload), reg, "", fmtNow, 0)
	require.Equal(t, StateActive, st.State, st.Reason)
	assert.True(t, st.HasFeature(FeatureAirgapUpdates))

	body := strings.TrimPrefix(fmtValidPayload, `{"format":1,`)
	cases := map[string]struct{ payload, reason string }{
		"format 2":           {`{"format":2,` + body, "format 2 is not supported"},
		"format 0":           {`{"format":0,` + body, "format 0 is not supported"},
		"no format":          {`{` + body, "no format field"},
		"format as string":   {`{"format":"1",` + body, "parse payload"},
		"repeated format":    {`{"format":1,"format":1,` + body, "parse payload"},
		"repeated not_after": {strings.Replace(fmtValidPayload, `"not_after"`, `"not_after":"2099-01-01T00:00:00Z","not_after"`, 1), "parse payload"},
		"repeated features":  {strings.Replace(fmtValidPayload, `"features"`, `"features":["billing"],"features"`, 1), "parse payload"},
		"unknown field":      {strings.Replace(fmtValidPayload, `"plan"`, `"seats_unlimited":true,"plan"`, 1), "parse payload"},
		"old key_id field":   {strings.Replace(fmtValidPayload, `"plan"`, `"key_id":"lic-1","plan"`, 1), "parse payload"},
		"case-folded name":   {strings.Replace(fmtValidPayload, `"not_after"`, `"Not_After"`, 1), "parse payload"},
		"trailing data":      {fmtValidPayload + `{}`, "parse payload"},
		"no licensee":        {strings.Replace(fmtValidPayload, `"licensee":"Acme",`, ``, 1), "no licensee"},
		"no issued_at":       {strings.Replace(fmtValidPayload, `"issued_at":"2026-01-01T00:00:00Z",`, ``, 1), "no issued_at"},
		"no not_after":       {strings.Replace(fmtValidPayload, `,"not_after":"2027-01-01T00:00:00Z"`, ``, 1), "no not_after"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, fmtValidPayload, tc.payload)
			st := Evaluate(token(tc.payload), reg, "", fmtNow, 0)
			require.Equal(t, StateInvalid, st.State)
			assert.Contains(t, st.Reason, tc.reason)
			assert.False(t, st.HasFeature(FeatureAirgapUpdates))
		})
	}
}

// TestEvaluate_SignatureSetPolicy: the licence token follows the same multi-signature
// rules as the bundle (pkg/trust VerifySet).
func TestEvaluate_SignatureSetPolicy(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, stranger, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeLicense, "lic-1", pub))
	pub2, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	require.NoError(t, reg.Add(trust.PurposeLicense, "lic-2", pub2))
	msg := []byte(fmtValidPayload)
	good := trust.NewEd25519Signature("lic-1", ed25519.Sign(priv, msg))
	untrusted := trust.NewEd25519Signature("lic-9", ed25519.Sign(stranger, msg))

	st := Evaluate(rawToken(t, fmtValidPayload, untrusted, good), reg, "", fmtNow, 0)
	require.Equal(t, StateActive, st.State, "an untrusted second signature counts for nothing: %s", st.Reason)

	refused := map[string]string{
		"unknown algorithm beside a valid signature": rawToken(t, fmtValidPayload, good, trust.Signature{Alg: "ml-dsa-65", KeyID: "pq", Sig: good.Sig}),
		"only untrusted signatures":                  rawToken(t, fmtValidPayload, untrusted),
		"bad signature by the trusted key":           rawToken(t, fmtValidPayload, trust.NewEd25519Signature("lic-1", ed25519.Sign(stranger, msg))),
		"bad trusted signature beside a valid one":   rawToken(t, fmtValidPayload, good, trust.NewEd25519Signature("lic-2", ed25519.Sign(stranger, msg))),
		"bare signature (pre-format token)":          base64.RawURLEncoding.EncodeToString(msg) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg)),
	}
	for name, tok := range refused {
		t.Run(name, func(t *testing.T) {
			st := Evaluate(tok, reg, "", fmtNow, 0)
			require.Equal(t, StateInvalid, st.State)
			assert.Contains(t, st.Reason, "signature")
		})
	}
}

// TestIssue_WritesFormatAndSignatureSet: Issue emits format 1, no key_id in the payload,
// and a one-entry Ed25519 set naming the key.
func TestIssue_WritesFormatAndSignatureSet(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	tok, err := Issue(License{Licensee: "Acme", IssuedAt: fmtNow, NotAfter: fmtNow.AddDate(1, 0, 0), KeyID: "lic-1"}, priv)
	require.NoError(t, err)
	payload, set, err := parseToken(tok)
	require.NoError(t, err)
	assert.Contains(t, string(payload), `"format":1`)
	assert.NotContains(t, string(payload), "key_id")
	require.Len(t, set.Signatures, 1)
	assert.Equal(t, trust.Signature{Alg: trust.AlgEd25519, KeyID: "lic-1", Sig: set.Signatures[0].Sig}, set.Signatures[0])

	_, err = Issue(License{Licensee: "Acme", NotAfter: fmtNow, KeyID: "lic-1"}, priv)
	require.Error(t, err, "Issue refuses a licence without issued_at")
}
