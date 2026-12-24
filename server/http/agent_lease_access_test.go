package http

// ADR-061 Amendment 1 §4 (PR 5) at the REST transport: the by-reference lease
// route and revoke-own, through the real router and
// real bearer tokens. The core cases (TTL, ceiling, other identity's lease,
// lookup failure) are in internal/core/agent_lease_test.go.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const agentLeaseHTTPRef = "guardproj/prod/pg-ro"

// buildAgentLeaseWorld is the agent release world plus a dynamic config
// "pg-ro" in guardproj/prod (fake engine) and an `agent` identity
// "agent-leaser" holding secrets.read, secrets.release_to_agent and
// dynamic_secrets.lease at the project.
func buildAgentLeaseWorld(t *testing.T) (*denialWorld, *dynamictest.FakeEngine) {
	t.Helper()
	w := buildAgentReleaseWorld(t, false)
	ctx := context.Background()
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "al-dek.key", SaltPath: "al-kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("agent-lease-passphrase"))
	w.c.SetAuthEncryptor(enc)
	fake := &dynamictest.FakeEngine{NativeExpiry: true}
	w.c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })
	_, err := w.c.CreateDynamicSecretConfig(ctx, &core.CreateDynamicSecretConfigRequest{
		Name: "pg-ro", ProjectID: w.projID, EnvironmentID: w.envID, BackendType: "postgres",
		AdminDSN: "postgres://admin:s3cr3t@db.internal:5432/app", CreationTemplate: "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};",
		DefaultTTLSeconds: 3600, CreatedBy: "guardadmin", ActorID: w.adminID,
	})
	require.NoError(t, err)

	perm := func(name, action string) models.Permission {
		var p models.Permission
		if e := w.db.Where("name = ?", name).First(&p).Error; e != nil {
			p = models.Permission{Name: name, Resource: strings.SplitN(name, ".", 2)[0], Action: action}
			require.NoError(t, w.db.Create(&p).Error)
		}
		return p
	}
	leaser := models.Role{Name: "guard-leaser", NameFolded: "guard-leaser"}
	require.NoError(t, w.db.Create(&leaser).Error)
	for _, p := range []models.Permission{perm("dynamic_secrets.lease", "lease"), perm("secrets.read", "read"), perm("secrets.release_to_agent", "release_to_agent")} {
		require.NoError(t, w.db.Create(&models.RolePermission{RoleID: leaser.ID, PermissionID: p.ID}).Error)
	}
	for _, name := range []string{"agent-leaser", "agent-leaser-2"} {
		m, err := w.c.CreateMachineIdentity(ctx, w.projID, name, core.MachineTypeAgent, "", "", w.adminID, 0)
		require.NoError(t, err)
		require.NoError(t, w.db.Create(&models.MachineIdentityRole{MachineIdentityID: m.ID, RoleID: leaser.ID, ProjectID: w.projID}).Error)
		tok, err := w.c.IssueMachineToken(ctx, w.projID, m.ID, w.adminID, core.IssueMachineTokenParams{Name: name})
		require.NoError(t, err)
		w.tokens[name] = tok.PlainToken
	}
	return w, fake
}

func servePOST(w *denialWorld, url, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, req)
	return rec
}

type issuedLeaseBody struct {
	Data struct {
		LeaseID  string `json:"lease_id"`
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"data"`
}

func issueByRef(t *testing.T, w *denialWorld, token string) issuedLeaseBody {
	t.Helper()
	rec := servePOST(w, "/api/v1/dynamic-secrets/issue?ref="+agentLeaseHTTPRef, token, `{"ttl_seconds":7200}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got issuedLeaseBody
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.NotEmpty(t, got.Data.LeaseID)
	require.NotEmpty(t, got.Data.Password)
	return got
}

// TestAgentLease_HTTPIssueByRefAndRevokeOwn: the agent issues by reference and
// revokes its own lease; another agent's revoke-own of it is 403; a ref to a
// project that does not exist is the same 403 as no authority; a config not
// there at an authorized scope is 404; a malformed ref is 400; the service
// identity (secrets.read only) is 403.
func TestAgentLease_HTTPIssueByRefAndRevokeOwn(t *testing.T) {
	w, fake := buildAgentLeaseWorld(t)
	lease := issueByRef(t, w, w.tokens["agent-leaser"])

	rec := servePOST(w, "/api/v1/dynamic-secrets/leases/"+lease.Data.LeaseID+"/revoke-own", w.tokens["agent-leaser-2"], "")
	assert.Equal(t, http.StatusForbidden, rec.Code, "another agent's lease: %s", rec.Body.String())
	rec = servePOST(w, "/api/v1/dynamic-secrets/leases/no-such-lease/revoke-own", w.tokens["agent-leaser-2"], "")
	assert.Equal(t, http.StatusForbidden, rec.Code, "an unknown lease answers as another's: %s", rec.Body.String())
	rec = servePOST(w, "/api/v1/dynamic-secrets/leases/"+lease.Data.LeaseID+"/renew", w.tokens["agent-leaser"], `{"ttl_seconds":900}`)
	assert.Equal(t, http.StatusForbidden, rec.Code, "no renew for an agent (the route gate refuses it first): %s", rec.Body.String())
	assert.Empty(t, fake.Revoked)

	rec = servePOST(w, "/api/v1/dynamic-secrets/leases/"+lease.Data.LeaseID+"/revoke-own", w.tokens["agent-leaser"], "")
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, fake.Revoked, lease.Data.Username)

	for name, tc := range map[string]struct {
		ref, token string
		want       int
	}{
		"unknown project":         {"no-such/prod/pg-ro", w.tokens["agent-leaser"], http.StatusForbidden},
		"unknown env":             {"guardproj/nope/pg-ro", w.tokens["agent-leaser"], http.StatusForbidden},
		"unknown config":          {"guardproj/prod/nope", w.tokens["agent-leaser"], http.StatusNotFound},
		"malformed ref":           {"not-a-ref", w.tokens["agent-leaser"], http.StatusBadRequest},
		"no lease authority":      {agentLeaseHTTPRef, w.tokens["agent-released"], http.StatusForbidden},
		"service, read only":      {agentLeaseHTTPRef, w.tokens["machine"], http.StatusForbidden},
		"no authority, no config": {"guardproj/prod/nope", w.tokens["agent-released"], http.StatusForbidden},
	} {
		rec := servePOST(w, "/api/v1/dynamic-secrets/issue?ref="+tc.ref, tc.token, "")
		assert.Equal(t, tc.want, rec.Code, "%s: %s", name, rec.Body.String())
	}
	assert.Len(t, fake.Issued, 1, "only the first issue minted")
}
