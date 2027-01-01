package rotation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Graph client's response-size cap (maxGraphResponseBytes, azure.go do) and timeout had no
// test that fails when the guard is removed. The Timeout is a constant, so it is pinned on the
// production client; the body cap is driven through the real do() against an in-process peer.

func TestAzureGraphHTTPClient_HasTimeout(t *testing.T) {
	assert.Equal(t, azureHTTPTimeout, azureGraphHTTPClient().Timeout, "the Graph client must bound every call end to end")
}

func azureOversizedPeer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"displayName":"` + strings.Repeat("a", maxGraphResponseBytes+1024) + `"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAzureGraphClient_OversizedResponseFailsClosed(t *testing.T) {
	srv := azureOversizedPeer(t)
	c := &azureGraphClient{tokenSource: hostileTokenSource{}, http: srv.Client()}
	var out struct {
		DisplayName string `json:"displayName"`
	}
	require.Error(t, c.do(context.Background(), http.MethodGet, srv.URL, nil, &out), "a reply over maxGraphResponseBytes must not decode")
	assert.Empty(t, out.DisplayName)
}

// Negative control for the test above: the same reply decodes fine without the LimitReader,
// so that test fails because of the cap and not because the peer's JSON is bad.
func TestAzureGraphClient_NoBodyCap_DecodesOversizedResponse(t *testing.T) {
	srv := azureOversizedPeer(t)
	resp, err := srv.Client().Get(srv.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		DisplayName string `json:"displayName"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	assert.Greater(t, len(out.DisplayName), maxGraphResponseBytes)
}
