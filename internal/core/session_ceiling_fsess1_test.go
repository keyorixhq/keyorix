package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// F-SESS-1: the shipped template sets access_ttl 24h and absolute_ttl 12h. The
// server must end the session at the configured 12h ceiling (ADR-112: short
// default session lifetime); it used to raise the ceiling to the 24h access
// window, so a token minted at login stayed valid for 24h.
func TestMintSession_TemplateDefaults_TokenEndsAtTwelveHourCeiling(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	captured := captureCreatedSession(store)
	c := newSessionCore(store, 24*time.Hour, 12*time.Hour)

	_, err := c.mintSession(context.Background(), 1, "ua", "ip")
	require.NoError(t, err)

	require.NotNil(t, captured.AbsoluteExpiresAt)
	require.Equal(t, sessionTestNow.Add(12*time.Hour), *captured.AbsoluteExpiresAt)
	require.Equal(t, sessionTestNow.Add(12*time.Hour), *captured.ExpiresAt,
		"the first token must not outlive the 12h ceiling")
}
