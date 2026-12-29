package http

// ADR-061 Amendment 1 §4 (PR 5) at the REST transport: the by-reference lease
// route, revoke-own, and the agent access view, through the real router and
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
		tok, err := w.c.IssueMachineToken(ctx, w.projID, m.ID, w.adminID, core.IssueMachineTokenParams{Name: name, ExpiresAt: agentTokenExpiry()})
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
	// The body is optional (the empty bodies above reach core), but a malformed
	// one is refused before anything is minted, never read as "no TTL asked".
	rec = servePOST(w, "/api/v1/dynamic-secrets/issue?ref="+agentLeaseHTTPRef, w.tokens["agent-leaser"], `{"ttl_seconds":`)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "malformed body: %s", rec.Body.String())
	assert.Len(t, fake.Issued, 1, "only the first issue minted")
}

// TestAgentAccess_NoValueOrCredentialInResponse is the oracle for the access
// view: after the agent has read nothing but holds a released secret and has
// issued a lease, the view lists the secret ref (released) and the config ref,
// and neither the secret value, the lease id nor any part of the lease
// credential (or the config's admin DSN) appears anywhere in the response.
func TestAgentAccess_NoValueOrCredentialInResponse(t *testing.T) {
	w, _ := buildAgentLeaseWorld(t)
	const value = "ORACLE-SECRET-VALUE-7f3a"
	w.newSecret(t, "oracle-secret", value, w.envID)
	lease := issueByRef(t, w, w.tokens["agent-leaser"])

	rec := serveREST(w, "/api/v1/agent/access", w.tokens["agent-leaser"], "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	body := rec.Body.String()
	for what, secret := range map[string]string{
		"secret value": value, "lease id": lease.Data.LeaseID, "lease username": lease.Data.Username,
		"lease password": lease.Data.Password, "admin DSN password": "s3cr3t",
	} {
		assert.NotContains(t, body, secret, "the access view must never carry the %s", what)
	}

	var got struct {
		Data core.AgentAccess `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	var refs []string
	for _, s := range got.Data.Secrets {
		refs = append(refs, s.Ref)
		if s.Ref == "guardproj/prod/oracle-secret" {
			assert.True(t, s.Released, "agent-leaser holds secrets.release_to_agent")
		}
	}
	assert.Contains(t, refs, "guardproj/prod/oracle-secret", "premise: the secret is listed, so its absence of value is meaningful")
	require.Len(t, got.Data.DynamicConfigs, 1)
	assert.Equal(t, agentLeaseHTTPRef, got.Data.DynamicConfigs[0].Ref)
	assert.Equal(t, "postgres", got.Data.DynamicConfigs[0].BackendType)
	assert.Equal(t, 900, got.Data.LeaseDefaultTTLSeconds)
	assert.Equal(t, 3600, got.Data.LeaseMaxTTLSeconds)

	// agent-released reads but holds no lease permission: refs, no configs, and
	// the release flag follows its grant.
	rec = serveREST(w, "/api/v1/agent/access", w.tokens["agent-released"], "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), value)
	got.Data = core.AgentAccess{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Empty(t, got.Data.DynamicConfigs)
	assert.NotEmpty(t, got.Data.Secrets)

	rec = serveREST(w, "/api/v1/agent/access", w.tokens["agent-unreleased"], "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got.Data = core.AgentAccess{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	for _, s := range got.Data.Secrets {
		assert.False(t, s.Released, "%s: agent-unreleased holds no release grant", s.Ref)
	}

	// Not an agent: the service identity and the session are refused.
	for _, label := range []string{"machine", "session"} {
		rec = serveREST(w, "/api/v1/agent/access", w.tokens[label], "")
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", label, rec.Body.String())
	}
}
