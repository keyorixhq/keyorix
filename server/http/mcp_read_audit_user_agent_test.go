package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// N16-FIXES-1: a secret read by the real keyorix-mcp client is recorded in the secret
// access log (the only audit store with a user_agent column; the read handler passes
// the request's User-Agent header to core.LogSecretReadWithProject) with the client's
// own "keyorix-mcp/<version>" value. The reader is an `agent` identity holding the
// release grant (ADR-061 A1), so the real router releases the value and sets the
// agent-policy marker the client requires; nothing in front of it fakes that. What it does not check: which events are audited (unchanged by this work) or
// that keyorix-mcp's main() calls SetVersion with its build version (cmd/keyorix-mcp).
func TestMCPReadIsAuditedWithItsUserAgent(t *testing.T) {
	w := buildAgentReleaseWorld(t, false)
	ctx := context.Background()

	server := httptest.NewServer(w.router)
	defer server.Close()
	httpClient := &http.Client{Timeout: 5 * time.Second}

	sec := w.newSecret(t, "mcp-ua", "v-mcp", w.envID)

	// The read, through the real MCP client.
	mc, err := mcp.NewKeyorixClient(server.URL, w.tokens["agent-released"])
	require.NoError(t, err)
	mc.SetVersion("9.9.9-test")
	got, err := mc.GetSecret(ctx, "guardproj/prod/mcp-ua")
	require.NoError(t, err)
	require.Equal(t, "v-mcp", got)

	// The audit side, as an administrator (audit.read) sees it.
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/v1/secrets/%d/access-log?days=1", server.URL, sec.ID), nil)
	req.Header.Set("Authorization", "Bearer "+w.tokens["session"])
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var hist struct {
		Data struct {
			AccessLog []struct {
				Action    string `json:"action"`
				UserAgent string `json:"user_agent"`
			} `json:"access_log"`
		} `json:"data"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&hist))

	var reads []string
	for _, e := range hist.Data.AccessLog {
		if e.Action == "read" {
			reads = append(reads, e.UserAgent)
		}
	}
	assert.Equal(t, []string{"keyorix-mcp/9.9.9-test"}, reads,
		"exactly one read was made, recorded with the MCP client's User-Agent")
}
