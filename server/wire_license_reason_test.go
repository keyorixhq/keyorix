package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// captureLicenseLog runs fn with the standard logger pointed at a buffer and returns what
// it wrote. The logger is process-global, so callers must not be t.Parallel.
func captureLicenseLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(oldOut); log.SetFlags(oldFlags) })
	fn()
	return buf.String()
}

// TestLogLicenseStatus_CarriesRejectionReason: the startup line for a licence that grants
// nothing names why (#5823), for every rejection Evaluate can produce, on one line, and
// never repeats the token or the signature bytes.
func TestLogLicenseStatus_CarriesRejectionReason(t *testing.T) {
	pub, priv, err := trust.GenerateKey()
	require.NoError(t, err)
	_, otherPriv, err := trust.GenerateKey()
	require.NoError(t, err)

	const keyID = "lic-2026"
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	grace := 14 * 24 * time.Hour

	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeLicense, keyID, pub))

	expiredKeyPub, expiredKeyPriv, err := trust.GenerateKey()
	require.NoError(t, err)
	regExpiredKey := trust.NewRegistry()
	require.NoError(t, regExpiredKey.AddValidUntil(trust.PurposeLicense, keyID, expiredKeyPub, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)))

	mint := func(key ed25519.PrivateKey, kid string, mod func(*licenseverify.License)) string {
		lic := licenseverify.License{
			Licensee: "Acme", Plan: "enterprise", Features: []string{licenseverify.FeatureBilling},
			IssuedAt: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(180 * 24 * time.Hour),
			DeploymentID: "dep-1", KeyID: kid,
		}
		if mod != nil {
			mod(&lic)
		}
		tok, err := licenseverify.Issue(lic, key)
		require.NoError(t, err)
		return tok
	}

	cases := []struct {
		name       string
		token      string
		reg        *trust.KeyRegistry
		now        time.Time
		wantState  licenseverify.State
		wantReason string
	}{
		{"bad signature", mint(otherPriv, keyID, nil), reg, now, licenseverify.StateInvalid, "signature verification failed"},
		{"unknown key", mint(priv, "someone-else", nil), reg, now, licenseverify.StateInvalid, "no trusted key for key-id"},
		{"no trusted keys", mint(priv, keyID, nil), trust.NewRegistry(), now, licenseverify.StateInvalid, "no trusted keys configured"},
		{"trusted key past its validity end", mint(expiredKeyPriv, keyID, nil), regExpiredKey, now, licenseverify.StateInvalid, "past its validity end"},
		{"clock before issued_at", mint(priv, keyID, nil), reg, now.Add(-60 * 24 * time.Hour), licenseverify.StateInvalid, "before the license was issued"},
		{"grace exhausted", mint(priv, keyID, func(l *licenseverify.License) {
			l.NotAfter = now.Add(-grace - 24*time.Hour)
		}), reg, now, licenseverify.StateExpired, "license expired on"},
		{"deployment mismatch", mint(priv, keyID, func(l *licenseverify.License) { l.DeploymentID = "dep-other" }), reg, now, licenseverify.StateInvalid, "bound to deployment"},
		{"malformed token", "not-a-token", reg, now, licenseverify.StateInvalid, "malformed token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := licenseverify.Evaluate(tc.token, tc.reg, "dep-1", tc.now, grace)
			require.Equal(t, tc.wantState, st.State, "premise: the scenario must reach this state; reason %q", st.Reason)

			out := captureLicenseLog(t, func() { logLicenseStatus(st) })

			assert.Contains(t, out, "community baseline (state "+string(tc.wantState)+")")
			assert.Contains(t, out, tc.wantReason)
			assert.Equal(t, 1, strings.Count(out, "\n"), "one line, got %q", out)

			// Never the token or its parts: payload, signature, or the whole token.
			assert.NotContains(t, out, tc.token)
			for part := range strings.SplitSeq(tc.token, ".") {
				if len(part) >= 8 {
					assert.NotContains(t, out, part)
				}
			}
			if parts := strings.Split(tc.token, "."); len(parts) == 2 {
				if sig, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
					assert.NotContains(t, out, string(sig))
					assert.NotContains(t, out, base64.StdEncoding.EncodeToString(sig))
					assert.NotContains(t, out, base64.RawStdEncoding.EncodeToString(sig))
				}
			}
		})
	}
}

// TestLogLicenseStatus_GrantingLicenceKeepsItsLine: a licence that grants prints the
// licensee line unchanged and no rejection reason.
func TestLogLicenseStatus_GrantingLicenceKeepsItsLine(t *testing.T) {
	out := captureLicenseLog(t, func() {
		logLicenseStatus(licenseverify.Status{State: licenseverify.StateActive, Licensee: "Acme", Plan: "enterprise"})
	})
	assert.Equal(t, "License: Acme (enterprise) — state active\n", out)
}

// TestLogLicenseStatus_NoLicenceSaysSo: with no licence configured the line still names the
// state and says why (the reason Evaluate gives for an empty token).
func TestLogLicenseStatus_NoLicenceSaysSo(t *testing.T) {
	st := licenseverify.Evaluate("", trust.NewRegistry(), "", time.Now(), 0)
	out := captureLicenseLog(t, func() { logLicenseStatus(st) })
	assert.Contains(t, out, "community baseline (state none)")
	assert.Contains(t, out, "no license installed")
}
