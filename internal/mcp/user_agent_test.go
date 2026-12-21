package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// N16-FIXES-1: the client identifies itself as keyorix-mcp/<version>, not Go's default
// "Go-http-client/1.1", so the server's secret access log can tell an MCP read apart.
func TestKeyorixClient_SendsOwnUserAgent(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("User-Agent"))
		mu.Unlock()
		w.Header().Set(agentPolicyHeader, "1")
		_, _ = w.Write([]byte(`{"data":{"value":"v"}}`))
	}))
	t.Cleanup(srv.Close)

	c := mustClient(t, srv.URL, "tok")
	_, err := c.GetSecret(context.Background(), "p/e/n")
	require.NoError(t, err)

	c.SetVersion("1.2.3")
	_, err = c.GetSecret(context.Background(), "p/e/n")
	require.NoError(t, err)

	assert.Equal(t, []string{"keyorix-mcp/dev", "keyorix-mcp/1.2.3"}, seen)
}
