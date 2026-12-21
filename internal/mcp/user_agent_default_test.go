package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// N16-FIXES-1: a client that was never given a version still names itself, rather than
// sending Go's default "Go-http-client/1.1". Kept apart from user_agent_test.go, which
// calls SetVersion, so this one fails on its assertion (not on a build error) before the fix.
func TestKeyorixClient_DefaultUserAgentIsNotGoDefault(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		w.Header().Set(agentPolicyHeader, "1")
		_, _ = w.Write([]byte(`{"data":{"value":"v"}}`))
	}))
	t.Cleanup(srv.Close)

	_, err := mustClient(t, srv.URL, "tok").GetSecret(context.Background(), "p/e/n")
	require.NoError(t, err)
	assert.Equal(t, "keyorix-mcp/dev", got)
}
