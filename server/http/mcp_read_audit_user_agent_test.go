package http

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// N16-FIXES-1: a secret read by the real keyorix-mcp client is recorded in the secret
// access log (the only audit store with a user_agent column; the read handler passes
// the request's User-Agent header to core.LogSecretReadWithProject) with the client's
// own "keyorix-mcp/<version>" value. What it does not check: which events are audited
// (unchanged by this work) or that keyorix-mcp's main() calls SetVersion with its
// build version (cmd/keyorix-mcp).
func TestMCPReadIsAuditedWithItsUserAgent(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	core := newTestCore(t)
	token := createTestToken(t, core)

	ctx := context.Background()
	projects, err := core.ListProjects(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, projects)
	project := projects[0]
	envs, err := core.ListEnvironmentsByProject(ctx, project.ID)
	require.NoError(t, err)
	require.NotEmpty(t, envs)
	env := envs[0]

	router, err := NewRouter(&config.Config{}, core)
	require.NoError(t, err)
	// keyorix-mcp refuses a value response without the X-Keyorix-Agent-Policy marker
	// (A1-MCP-CLIENT-1, fail closed against a server older than ADR-061 A1). This test is
	// about the audit User-Agent, not the release gate, so the front handler stands in for
	// a policy-enforcing server and does not depend on which server build the tree has.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Keyorix-Agent-Policy", "1")
		router.ServeHTTP(w, r)
	}))
	defer server.Close()
	httpClient := &http.Client{Timeout: 5 * time.Second}

	body, _ := json.Marshal(map[string]any{
		"name": "mcp-ua", "value": "v-mcp", "project_id": project.ID,
		"environment_id": env.ID, "type": "password",
	})
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/secrets", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	var created struct {
		Data struct {
			ID uint `json:"id"`
		} `json:"data"`
	}
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	_ = resp.Body.Close()
	require.NotZero(t, created.Data.ID, "create response must carry the secret id")

	// The read, through the real MCP client.
	mc, err := mcp.NewKeyorixClient(server.URL, token)
	require.NoError(t, err)
	mc.SetVersion("9.9.9-test")
	got, err := mc.GetSecret(ctx, project.Name+"/"+env.Name+"/mcp-ua")
	require.NoError(t, err)
	require.Equal(t, "v-mcp", got)

	// The audit side, as an administrator (audit.read) sees it.
	req, _ = http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/v1/secrets/%d/access-log?days=1", server.URL, created.Data.ID), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = httpClient.Do(req)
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
