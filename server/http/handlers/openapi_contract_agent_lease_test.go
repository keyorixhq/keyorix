package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

// Contract tests for the ADR-061 Amendment 1 §4 (PR 5) operations. They reuse
// the fixture of openapi_contract_pr1_test.go and are named in contracttest's
// exercisingTests registry. The authorization cases are in
// server/http/agent_lease_access_test.go and internal/core/agent_lease_test.go.

func TestContractAgentLease_IssueDynamicSecretLeaseByRef(t *testing.T) {
	h, cs, projID, envID := dynamicSecretFixturePR1(t)
	mkDynamicSecretConfigPR1(t, cs, projID, envID)

	req := withUserCtx(httptest.NewRequest(http.MethodPost,
		"/api/v1/dynamic-secrets/issue?ref=contract-pr1-ds-proj/production/contract-pr1-cfg", strings.NewReader(`{"ttl_seconds":1800}`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.IssueLeaseByRef(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestContractAgentLease_RevokeOwnDynamicSecretLease(t *testing.T) {
	h, cs, projID, envID := dynamicSecretFixturePR1(t)
	cfg := mkDynamicSecretConfigPR1(t, cs, projID, envID)
	lease, err := cs.IssueLease(context.Background(), cfg.ID, 1800, 1) // issued by user 1, the caller below
	require.NoError(t, err)

	req := withUserCtx(withChiParamsPR2(
		httptest.NewRequest(http.MethodPost, "/api/v1/dynamic-secrets/leases/x/revoke-own", nil),
		"leaseID", lease.LeaseID,
	))
	w := httptest.NewRecorder()
	h.RevokeOwnLease(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestContractAgentLease_GetAgentAccess(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	proj := &models.Project{Name: "contract-agent-proj"}
	require.NoError(t, db.Create(proj).Error)
	env := &models.Environment{ProjectID: proj.ID, Name: "production"}
	require.NoError(t, db.Create(env).Error)
	require.NoError(t, db.Create(&models.DynamicSecretConfig{Name: "pg-ro", ProjectID: proj.ID, EnvironmentID: env.ID, BackendType: "postgres"}).Error)
	perm := &models.Permission{Name: "dynamic_secrets.lease", Resource: "dynamic_secrets", Action: "lease"}
	require.NoError(t, db.Create(perm).Error)
	role := &models.Role{Name: "contract-leaser", NameFolded: "contract-leaser"}
	require.NoError(t, db.Create(role).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: role.ID, PermissionID: perm.ID}).Error)
	m, err := cs.CreateMachineIdentity(context.Background(), proj.ID, "contract-agent", core.MachineTypeAgent, "", "", 1, 0)
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.MachineIdentityRole{MachineIdentityID: m.ID, RoleID: role.ID, ProjectID: proj.ID}).Error)

	req := withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/agent/access", nil))
	req = req.WithContext(core.WithMachineIdentityType(core.WithMachineActor(req.Context(), m.ID), core.MachineTypeAgent))
	w := httptest.NewRecorder()
	NewAgentAccessHandler(cs).GetAccess(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "contract-agent-proj/production/pg-ro")
}
