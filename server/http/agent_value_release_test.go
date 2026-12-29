package http

// ADR-061 Amendment 1 §2/§3 at the transports: the agent value-release gate
// answers the same on every value-read route an agent can call (REST by id,
// REST by reference, gRPC GetSecretValue), writes one refused secret.read row
// with the amendment's reason, and leaves every other principal unchanged.
// The core cases (admin bypass, scope, missing type) are in
// internal/core/agent_value_release_test.go.
//
// The wire contract (codes, audit reasons, header names) is spelled as literals,
// not core constants: it is what keyorix-mcp (PR 4) mirrors, and it keeps this
// file compiling against the pre-gate tree for the red/green proof.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// buildAgentReleaseWorld is the denial world plus three `agent` identities in
// guardproj, each with its own token:
//   - agent-unreleased: secrets.read only (guard-reader);
//   - agent-released:   guard-reader plus a role listing secrets.release_to_agent;
//   - agent-admin:      guard-reader plus project_admin and global admin, written
//     straight to storage past the grant-time refusal (a pre-A1 grant).
func buildAgentReleaseWorld(t *testing.T, skipReads bool) *denialWorld {
	t.Helper()
	w := buildDenialWorld(t, skipReads)
	ctx := context.Background()
	ls := store.NewLocalStorage(w.db)

	var reader models.Role
	require.NoError(t, w.db.Where("name = ?", "guard-reader").First(&reader).Error)
	var release models.Permission
	if e := w.db.Where("name = ?", "secrets.release_to_agent").First(&release).Error; e != nil {
		release = models.Permission{Name: "secrets.release_to_agent", Resource: "secrets", Action: "release_to_agent"}
		require.NoError(t, w.db.Create(&release).Error)
	}
	releaser := models.Role{Name: "guard-releaser", NameFolded: "guard-releaser"}
	require.NoError(t, w.db.Create(&releaser).Error)
	require.NoError(t, w.db.Create(&models.RolePermission{RoleID: releaser.ID, PermissionID: release.ID}).Error)

	agent := func(name string, extra ...func(m *models.MachineIdentity)) {
		m, err := w.c.CreateMachineIdentity(ctx, w.projID, name, core.MachineTypeAgent, "", "", w.adminID, 0)
		require.NoError(t, err)
		require.NoError(t, w.c.AssignMachineRole(ctx, m.ID, reader.ID, core.Scope{ProjectID: w.projID}, w.adminID, false))
		for _, f := range extra {
			f(m)
		}
		tok, err := w.c.IssueMachineToken(ctx, w.projID, m.ID, w.adminID, core.IssueMachineTokenParams{Name: name, ExpiresAt: agentTokenExpiry()})
		require.NoError(t, err)
		w.tokens[name] = tok.PlainToken
	}
	agent("agent-unreleased")
	agent("agent-released", func(m *models.MachineIdentity) {
		require.NoError(t, w.c.AssignMachineRole(ctx, m.ID, releaser.ID, core.Scope{ProjectID: w.projID}, w.adminID, false))
	})
	agent("agent-admin", func(m *models.MachineIdentity) {
		for name, scope := range map[string]core.Scope{"project_admin": {ProjectID: w.projID}, "admin": {}} {
			r, err := ls.GetRoleByName(ctx, name)
			require.NoError(t, err, name)
			require.NoError(t, ls.AssignMachineRole(ctx, m.ID, r.ID, scope), name)
		}
	})
	return w
}

// agentValueRoutes are the value-read routes a machine principal can call.
func agentValueRoutes(w *denialWorld) []valueReadRoute {
	var out []valueReadRoute
	for _, r := range valueReadRoutes("guardproj", "prod", w.projID) {
		if slices.Contains(r.principals, "machine") {
			out = append(out, r)
		}
	}
	return out
}

// TestAgentValueRelease_HTTPAndGRPCParity: on every machine value-read route,
// an agent without the release grant (with or without admin roles) gets the
// same refusal, code and audit reason over REST and gRPC; the released agent,
// the service identity and the session read as before.
//
// Both insecure_audit_skip_reads settings: the refused row is written at both;
// a released read's row (and its marker) exists only when reads are audited.
func TestAgentValueRelease_HTTPAndGRPCParity(t *testing.T) {
	for _, skip := range []bool{false, true} {
		t.Run(fmt.Sprintf("insecure_audit_skip_reads=%v", skip), func(t *testing.T) {
			agentReleaseParity(t, buildAgentReleaseWorld(t, skip), skip)
		})
	}
}

func agentReleaseParity(t *testing.T, w *denialWorld, skipReads bool) {
	routes := agentValueRoutes(w)
	require.Len(t, routes, 3, "REST by id, REST by ref, gRPC GetSecretValue")
	n := 0
	for _, route := range routes {
		for _, principal := range []string{"agent-unreleased", "agent-admin"} {
			t.Run(route.name+"/"+principal+" refused", func(t *testing.T) {
				n++
				plaintext := fmt.Sprintf("AGENT-WITHHELD-%d-7c1e", n)
				sec := w.newSecret(t, fmt.Sprintf("agentwithheld%d", n), plaintext, w.envID)
				mark := lastAuditID(t, w.guardParityWorld)
				got := route.read(w.guardParityWorld, w.tokens[principal], sec)
				require.False(t, got.ok, "the value was released: %+v", got)
				assert.NotContains(t, got.restBody, plaintext)
				if got.transport == "rest" {
					assert.Equal(t, http.StatusForbidden, got.restCode)
					assert.Equal(t, "SecretValueNotReleasedToAgent", got.errCode)
					assert.Equal(t, "This secret's value is not released to agent identities.", got.errMsg)
					var d struct {
						Identity, Project, Environment string
						RequiredRole                   string `json:"required_role"`
						Secret                         struct {
							Name    string
							Version int
						}
					}
					require.NoError(t, json.Unmarshal([]byte(got.details), &d), "details: %s", got.details)
					assert.Equal(t, principal, d.Identity)
					assert.Equal(t, "guardproj", d.Project)
					assert.Equal(t, "prod", d.Environment)
					assert.Equal(t, "project_agent_static_values", d.RequiredRole)
					assert.Equal(t, sec.Name, d.Secret.Name)
					assert.Equal(t, 1, d.Secret.Version)
				} else {
					assert.Equal(t, codes.PermissionDenied, got.grpcCode)
					assert.Equal(t, "This secret's value is not released to agent identities.", got.grpcMsg)
					assert.Equal(t, "keyorix.secrets/SecretValueNotReleasedToAgent", got.grpcInfo)
				}
				rows := refusedReadRowsAfter(t, w.guardParityWorld, mark)
				require.Len(t, rows, 1, "one refused secret.read row")
				assert.Equal(t, "agent_value_not_released", rows[0].diff.Reason)
				assert.Equal(t, routePath[route.handler], rows[0].diff.Path)
				require.NotNil(t, rows[0].row.MachineIdentityID, "the row names the agent")
				require.NotNil(t, rows[0].row.SecretNodeID)
				assert.Equal(t, sec.ID, *rows[0].row.SecretNodeID)
			})
		}
		for _, principal := range []string{"agent-released", "machine", "session"} {
			t.Run(route.name+"/"+principal+" released", func(t *testing.T) {
				n++
				plaintext := fmt.Sprintf("AGENT-RELEASED-%d-7c1e", n)
				sec := w.newSecret(t, fmt.Sprintf("agentreleased%d", n), plaintext, w.envID)
				mark := lastAuditID(t, w.guardParityWorld)
				got := route.read(w.guardParityWorld, w.tokens[principal], sec)
				require.True(t, got.ok, "%+v", got)
				assert.Equal(t, plaintext, got.value)
				if skipReads {
					return
				}
				var diffs []string
				require.Eventually(t, func() bool {
					diffs = nil
					require.NoError(t, w.db.Model(&models.AuditEvent{}).
						Where("event_type = ? AND success = ? AND id > ?", "secret.read", true, mark).Pluck("diff", &diffs).Error)
					return len(diffs) > 0
				}, 5*time.Second, 20*time.Millisecond, "the read row is written")
				if principal == "agent-released" {
					assert.Contains(t, diffs, `{"client":"","release":"agent_permission"}`)
				} else {
					for _, d := range diffs {
						assert.NotContains(t, d, "agent_permission")
					}
				}
			})
		}
	}
}

// TestAgentValueRelease_PolicyHeaderOnValueReads: both REST value routes and
// gRPC GetSecretValue mark the response with X-Keyorix-Agent-Policy: 1, on a
// refusal as well as a release (keyorix-mcp withholds a value without it).
func TestAgentValueRelease_PolicyHeaderOnValueReads(t *testing.T) {
	w := buildAgentReleaseWorld(t, false)
	sec := w.newSecret(t, "policyheader", "POLICY-HEADER-VALUE", w.envID)
	for _, url := range []string{
		fmt.Sprintf("/api/v1/secrets/%d?include_value=true", sec.ID),
		"/api/v1/secrets/value?ref=guardproj/prod/" + sec.Name,
	} {
		for _, principal := range []string{"agent-released", "agent-unreleased", "session"} {
			rec := serveREST(w, url, w.tokens[principal], "")
			assert.Equal(t, "1", rec.Header().Get("X-Keyorix-Agent-Policy"), "%s as %s (%d)", url, principal, rec.Code)
		}
	}
	// A metadata-only fetch is not a value read and is not marked.
	rec := serveREST(w, fmt.Sprintf("/api/v1/secrets/%d", sec.ID), w.tokens["session"], "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Header().Get("X-Keyorix-Agent-Policy"))

	for _, principal := range []string{"agent-released", "agent-unreleased"} {
		var hdr metadata.MD
		_, _ = grpcValueRead(w, w.tokens[principal], "", sec, grpc.Header(&hdr))
		assert.Equal(t, []string{"1"}, hdr.Get("x-keyorix-agent-policy"), principal)
	}
}

// TestMcpClientHeader_NonAgentRefused: a value read carrying the
// keyorix-mcp client claim from a session or a non-agent machine identity is
// refused over REST and gRPC with McpRequiresAgentIdentity and audited with its
// reason; the released agent with the claim reads, and the claim is recorded.
func TestMcpClientHeader_NonAgentRefused(t *testing.T) {
	w := buildAgentReleaseWorld(t, false)
	const claim = "keyorix-mcp/0.1.0"
	const msg = "This token is not an agent identity; keyorix-mcp needs a machine identity of type agent."
	for i, principal := range []string{"session", "machine"} {
		sec := w.newSecret(t, fmt.Sprintf("mcpclaim%d", i), "MCP-CLAIM-VALUE", w.envID)

		mark := lastAuditID(t, w.guardParityWorld)
		rec := serveREST(w, "/api/v1/secrets/value?ref=guardproj/prod/"+sec.Name, w.tokens[principal], claim)
		assert.Equal(t, http.StatusForbidden, rec.Code, principal)
		assert.NotContains(t, rec.Body.String(), "MCP-CLAIM-VALUE")
		var env struct{ Error, Message string }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
		assert.Equal(t, "McpRequiresAgentIdentity", env.Error)
		assert.Equal(t, msg, env.Message)
		rows := refusedReadRowsAfter(t, w.guardParityWorld, mark)
		require.Len(t, rows, 1)
		assert.Equal(t, "mcp_requires_agent_identity", rows[0].diff.Reason)

		mark = lastAuditID(t, w.guardParityWorld)
		_, err := grpcValueRead(w, w.tokens[principal], claim, sec)
		st := status.Convert(err)
		assert.Equal(t, codes.PermissionDenied, st.Code(), principal)
		assert.Equal(t, msg, st.Message())
		assert.Equal(t, "McpRequiresAgentIdentity", errorInfoReason(st))
		rows = refusedReadRowsAfter(t, w.guardParityWorld, mark)
		require.Len(t, rows, 1)
		assert.Equal(t, "mcp_requires_agent_identity", rows[0].diff.Reason)

		// Without the claim the same principal reads as before.
		rec = serveREST(w, "/api/v1/secrets/value?ref=guardproj/prod/"+sec.Name, w.tokens[principal], "")
		assert.Equal(t, http.StatusOK, rec.Code, principal)
	}

	sec := w.newSecret(t, "mcpclaimagent", "MCP-AGENT-VALUE", w.envID)
	mark := lastAuditID(t, w.guardParityWorld)
	resp, err := grpcValueRead(w, w.tokens["agent-released"], claim, sec)
	require.NoError(t, err)
	assert.Equal(t, "MCP-AGENT-VALUE", resp.GetValue())
	require.Eventually(t, func() bool {
		var n int64
		require.NoError(t, w.db.Model(&models.AuditEvent{}).Where("event_type = ? AND success = ? AND id > ? AND diff = ?",
			"secret.read", true, mark, `{"client":"keyorix-mcp/0.1.0","release":"agent_permission"}`).Count(&n).Error)
		return n == 1
	}, 5*time.Second, 20*time.Millisecond, "the released read row carries the marker and the client claim")
}

func serveREST(w *denialWorld, url, token, client string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if client != "" {
		req.Header.Set("X-Keyorix-Client", client)
	}
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, req)
	return rec
}

func grpcValueRead(w *denialWorld, token, client string, sec *models.SecretNode, opts ...grpc.CallOption) (*pb.SecretValue, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kv := []string{"authorization", "Bearer " + token}
	if client != "" {
		kv = append(kv, "x-keyorix-client", client)
	}
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs(kv...))
	return w.grpc.GetSecretValue(ctx, &pb.GetSecretRequest{Id: uint32(sec.ID), IncludeValue: true}, opts...)
}

func errorInfoReason(st *status.Status) string {
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok {
			return info.GetReason()
		}
	}
	return ""
}
