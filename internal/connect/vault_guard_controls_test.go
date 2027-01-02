package connect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Guard-removed controls for two Vault client bounds that no test exercised through
// the production constructor (GUARD-CONTROLS-TAILS-1, follow-up to #6479): the
// http.Client Timeout and the io.LimitReader on every body read in vault.go.

// requestBudget reports how long the client lets one request run: the deadline the
// client's own Timeout puts on the request context, observed by a transport double so
// nothing waits for it to expire.
func requestBudget(t *testing.T, c *http.Client) (time.Duration, bool) {
	t.Helper()
	cc := *c
	var deadline time.Time
	var ok bool
	cc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		deadline, ok = r.Context().Deadline()
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	resp, err := cc.Get("http://127.0.0.1:1/")
	require.NoError(t, err)
	_ = resp.Body.Close()
	if !ok {
		return 0, false
	}
	return time.Until(deadline), true
}

func TestVaultClient_TimeoutBoundsEveryRequest(t *testing.T) {
	c := NewVaultConnector("v", "http://127.0.0.1:1", "tok", nil)
	left, ok := requestBudget(t, c.client)
	require.True(t, ok, "the production client puts no deadline on a request: a silent Vault would hang the caller")
	assert.Greater(t, left, time.Duration(0))
	assert.LessOrEqual(t, left, 15*time.Second, "the bound is the documented 15s")
	assert.Greater(t, left, 10*time.Second, "the bound is not silently shortened either")
}

// Control: the same observation on a client whose Timeout is removed reports no
// deadline, so the assertion above is red when vault.go drops the field.
func TestVaultClient_TimeoutRemoved_ControlIsRed(t *testing.T) {
	c := NewVaultConnector("v", "http://127.0.0.1:1", "tok", nil)
	c.client.Timeout = 0
	_, ok := requestBudget(t, c.client)
	assert.False(t, ok, "without the Timeout field the request carries no deadline: the guard test above would fail")
}

// oversizeBody is a body that is valid JSON on its own and whose useful part comes
// first, so a reader that is not capped parses it successfully; only the 1 MiB cap
// (which truncates it mid-string) turns it into an error.
func oversizeBody(prefix string) string {
	return prefix + `,"pad":"` + strings.Repeat("A", vaultMaxResponseBytes) + `"}`
}

func smallBody(prefix string) string {
	return prefix + `,"pad":"` + strings.Repeat("A", 1024) + `"}`
}

// vaultReplies serves the three Vault reads through a bare transport double: there
// is no sizeCappedRoundTripper in the path, so only vault.go's own LimitReader can
// stop an oversize body.
func vaultReplies(t *testing.T, c *VaultConnector, mount, token, secret string) {
	t.Helper()
	c.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body string
		switch {
		case strings.Contains(r.URL.Path, "/sys/internal/ui/mounts/"):
			body = mount
		case strings.HasSuffix(r.URL.Path, "/auth/token/lookup-self"):
			body = token
		default:
			body = secret
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
}

const (
	vaultMountV1Prefix = `{"data":{"path":"secret/","type":"kv","options":{"version":"1"}}`
	vaultTokenPrefix   = `{"data":{"ttl":60,"renewable":true}`
	vaultSecretPrefix  = `{"data":{"apikey":"abc123"}`
)

func TestVaultReads_LimitReaderHoldsWithoutTransportCap(t *testing.T) {
	// The fixtures are real answers once the cap is ignored.
	for name, b := range map[string]string{
		"mount": oversizeBody(vaultMountV1Prefix), "token": oversizeBody(vaultTokenPrefix), "secret": oversizeBody(vaultSecretPrefix),
	} {
		require.True(t, json.Valid([]byte(b)), "%s fixture must be valid JSON uncapped", name)
		require.Greater(t, len(b), vaultMaxResponseBytes)
	}

	t.Run("CheckTokenTTL", func(t *testing.T) {
		c := NewVaultConnector("v", "http://127.0.0.1:1", "tok", nil)
		vaultReplies(t, c, "", oversizeBody(vaultTokenPrefix), "")
		ttl, _, err := c.CheckTokenTTL(context.Background())
		require.Error(t, err, "an oversize token lookup must not parse (uncapped it would return ttl=60)")
		assert.Zero(t, ttl)
	})
	t.Run("mount-info", func(t *testing.T) {
		c := NewVaultConnector("v", "http://127.0.0.1:1", "tok", nil)
		vaultReplies(t, c, oversizeBody(vaultMountV1Prefix), "", smallBody(vaultSecretPrefix))
		_, err := c.GetSecret(context.Background(), "secret/legacy")
		require.Error(t, err, "an oversize mount-info reply must fail closed")
	})
	t.Run("secret", func(t *testing.T) {
		c := NewVaultConnector("v", "http://127.0.0.1:1", "tok", nil)
		vaultReplies(t, c, smallBody(vaultMountV1Prefix), "", oversizeBody(vaultSecretPrefix))
		val, err := c.GetSecret(context.Background(), "secret/legacy")
		require.Error(t, err, "an oversize secret reply must not be returned (uncapped it would yield the secret)")
		assert.Empty(t, val)
	})
}

// Control: the same replies, under the cap, succeed, so the errors above come from the
// size and not from the shape of the fixtures.
func TestVaultReads_UnderTheCap_Control(t *testing.T) {
	c := NewVaultConnector("v", "http://127.0.0.1:1", "tok", nil)
	vaultReplies(t, c, smallBody(vaultMountV1Prefix), smallBody(vaultTokenPrefix), smallBody(vaultSecretPrefix))

	ttl, renewable, err := c.CheckTokenTTL(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 60, ttl)
	assert.True(t, renewable)

	val, err := c.GetSecret(context.Background(), "secret/legacy")
	require.NoError(t, err)
	assert.JSONEq(t, `{"apikey":"abc123"}`, val)
}
