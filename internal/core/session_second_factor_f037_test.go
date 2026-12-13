package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// F-037-1: only a login that verified a second factor (TOTP, recovery code,
// WebAuthn) stamps it on the session; the plain login mint, which SSO and
// impersonation use, does not. A refresh carries the stamp onto the new token,
// and the per-request facts the transports read report it.
func TestSessionSecondFactor_StampedOnlyBySecondFactorLogin(t *testing.T) {
	c, _ := newBootstrappedCore(t)
	ctx := context.Background()
	audit := func(tgt auditTarget) {
		c.writeAuditEventFullOn(ctx, tgt, "auth.login", actorPtr(1), nil, nil, "ip", "test login")
	}
	facts := func(token string) *SessionAuthFacts {
		t.Helper()
		f, err := c.ResolveSessionAuthFacts(ctx, 1, token, "http")
		require.NoError(t, err)
		return f
	}

	plain, err := c.mintAuditedLoginSessionFor(ctx, 1, "ua", "ip", false, audit)
	require.NoError(t, err)
	require.False(t, facts(plain.SessionToken).SecondFactor, "an SSO/impersonation-style mint carries no second factor")

	mfa, err := c.mintAuditedSecondFactorSession(ctx, 1, "ua", "ip", audit)
	require.NoError(t, err)
	require.True(t, facts(mfa.SessionToken).SecondFactor, "a second-factor login stamps the session")

	refreshed, err := c.RefreshSession(ctx, mfa.SessionToken)
	require.NoError(t, err)
	require.True(t, facts(refreshed.SessionToken).SecondFactor, "a refresh keeps the stamp")
}
