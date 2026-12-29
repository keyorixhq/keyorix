package http

// raw_storage_handle_refusal_test.go — AUTHZ-RAW-STORAGE-AUDIT-1 item 3 (#6184).
//
// Every HTTP route whose handler reaches the raw storage handle
// ((*core.KeyorixCore).Storage(), docs/raw-storage-handle-callsites.md) is called
// over the real router as two callers that hold real permissions, but in ANOTHER
// project:
//
//	decoy_project_admin      a user whose only grant is project_admin of the decoy project
//	admin_pat_decoy_project  the global admin's PAT confined to the decoy project
//
// Both must get a 403, with no canary data in the body, and a write route must
// leave its target unchanged. The global admin's session is the control: it must
// get a 2xx (and, where the route returns tenant data, see the canary), or the
// refusals prove nothing. The zero-grant and write walks
// (zero_grant_read_family_test.go, write_routes_deny_walk_test.go) cover callers
// with no grant at all; this test adds the caller who holds the gating permission
// at the wrong scope, which is what a raw read after a mis-scoped gate would leak.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rawStorageRefusalRoute struct {
	site   string // the raw-storage call site the route reaches (file:function)
	method string
	path   string
	body   any
	// controlSeesCanary: the admin control's 2xx body must contain the canary.
	controlSeesCanary bool
	// controlStatus overrides the control's expected status (0 = any 2xx).
	controlStatus int
	// unchanged, for a write route, fails when the refused request changed state.
	unchanged func(t *testing.T)
}

func TestRawStorageHandleRoutesRefuseOtherProjectCallers(t *testing.T) {
	w := newPATGuardWorld(t)
	ctx := context.Background()
	st := w.core.Storage()

	// decoy_project_admin: project_admin of the decoy project, nothing else.
	decoyAdminID, decoyAdminSess := mkUserWithGlobalRole(t, w.core, "rshdecoyadmin", "")
	require.NoError(t, w.core.AddProjectMember(ctx, 1, w.decoyPID, decoyAdminID, "project_admin", false))
	// Drop the auto-assigned global baseline, so the decoy membership is the only grant.
	require.NoError(t, w.core.RemoveRoleFromUser(ctx, "rshdecoyadmin@example.com", "system_viewer"))

	perms, err := st.ListPermissions(ctx)
	require.NoError(t, err)
	var secretsReadID uint
	for _, p := range perms {
		if p.Name == "secrets.read" {
			secretsReadID = p.ID
		}
	}
	require.NotZero(t, secretsReadID)
	role, _, err := w.core.CreateRole(ctx, 1, patGuardCanary+"-role", patGuardCanary+" role", []uint{secretsReadID})
	require.NoError(t, err)
	campaign, err := w.core.OpenAccessReviewCampaign(ctx, 1, 0, w.canaryPID, patGuardCanary+"-campaign")
	require.NoError(t, err)
	peer, err := st.GetUserByEmail(ctx, "pgpeer@example.com")
	require.NoError(t, err)
	secretID := w.ownedSecret["admin_"]
	before, err := st.GetSecret(ctx, secretID)
	require.NoError(t, err)
	peerRolesBefore := len(mustUserRoles(t, w, peer.ID))

	routes := []rawStorageRefusalRoute{
		{site: "access_review_campaign_export_csv.go:ExportAccessReviewCampaignCSV", method: http.MethodGet,
			path: fmt.Sprintf("/api/v1/projects/%d/access-review/campaigns/%d/export.csv", w.canaryPID, campaign.Campaign.ID), controlSeesCanary: true},
		{site: "audit.go:ExportAuditLogs", method: http.MethodGet, path: "/api/v1/audit/export?limit=1000", controlSeesCanary: true},
		{site: "audit_export_csv.go:ExportAuditLogsCSV", method: http.MethodGet, path: "/api/v1/audit/export.csv", controlSeesCanary: true},
		{site: "audit_anomaly.go:ListAnomalyAlerts", method: http.MethodGet, path: "/api/v1/audit/anomalies"},
		{site: "crypto_inventory.go:cryptoInventoryInputs", method: http.MethodGet, path: "/api/v1/compliance/crypto-inventory"},
		{site: "rbac.go:GetRoleByName", method: http.MethodGet, path: "/api/v1/roles/by-name?name=" + patGuardCanary + "-role", controlSeesCanary: true},
		{site: "rbac.go:GetPermission", method: http.MethodGet, path: fmt.Sprintf("/api/v1/permissions/%d", secretsReadID)},
		{site: "secrets_usage.go:refuseUsageRowsMFA (UsageMostAccessed)", method: http.MethodGet, path: "/api/v1/secrets/usage/most-accessed" + w.canaryQuery()},
		{site: "secrets_usage.go:refuseUsageRowsMFA (UsageUnused)", method: http.MethodGet, path: "/api/v1/secrets/usage/unused" + w.canaryQuery(), controlSeesCanary: true},
		{site: "shares_query.go:secretsProjectIDs (ListShares)", method: http.MethodGet, path: "/api/v1/shares", controlSeesCanary: true},
		{site: "catalog.go:CreateProjectEnvironment", method: http.MethodPost,
			path: fmt.Sprintf("/api/v1/projects/%d/environments", w.canaryPID), body: map[string]string{"name": "rshprobeenv"},
			controlStatus: -1, // the control is not sent: it would create the environment
			unchanged: func(t *testing.T) {
				envs, err := st.ListEnvironmentsByProject(ctx, w.canaryPID)
				require.NoError(t, err)
				for _, e := range envs {
					assert.NotEqual(t, "rshprobeenv", e.Name, "a refused caller created an environment in the canary project")
				}
			}},
		{site: "rbac.go:UpdateRole", method: http.MethodPut, path: fmt.Sprintf("/api/v1/roles/%d", role.ID),
			body: map[string]string{"description": "rshprobe"}, controlStatus: -1,
			unchanged: func(t *testing.T) {
				r, err := st.GetRole(ctx, role.ID)
				require.NoError(t, err)
				assert.NotEqual(t, "rshprobe", r.Description, "a refused caller changed the canary role")
			}},
		{site: "users_roles.go:UpdateUserRoles", method: http.MethodPut, path: fmt.Sprintf("/api/v1/users/%d/roles", peer.ID),
			body: map[string]any{"role_ids": []uint{role.ID}}, controlStatus: -1,
			unchanged: func(t *testing.T) {
				assert.Len(t, mustUserRoles(t, w, peer.ID), peerRolesBefore, "a refused caller changed the canary peer's roles")
			}},
		{site: "secret_update_diff.go:updateSecretViaDiff", method: http.MethodPut, path: fmt.Sprintf("/api/v1/secrets/%d", secretID),
			body: map[string]any{"secret": map[string]any{"name": "rshprobe-renamed", "type": "password"}}, controlStatus: -1,
			unchanged: func(t *testing.T) {
				after, err := st.GetSecret(ctx, secretID)
				require.NoError(t, err)
				assert.Equal(t, before.Name, after.Name, "a refused caller renamed the canary secret")
			}},
	}

	callers := map[string]string{
		"decoy_project_admin":     decoyAdminSess,
		"admin_pat_decoy_project": w.tokens["admin_pat_decoy_project"],
	}
	// Non-vacuity: both callers authenticate and hold a real grant in the decoy
	// project, so a 403 below is the scope check, not a dead credential.
	for name, token := range callers {
		code, resp := w.get(t, token, fmt.Sprintf("/api/v1/projects/%d/environments", w.decoyPID))
		require.Equal(t, http.StatusOK, code, "fixture: %s must read its own (decoy) project: %.300s", name, resp)
		require.Contains(t, resp, "decoyenv", "fixture: %s must see the decoy environment", name)
	}
	for _, rt := range routes {
		t.Run(rt.site, func(t *testing.T) {
			var body []byte
			if rt.body != nil {
				var err error
				body, err = json.Marshal(rt.body)
				require.NoError(t, err)
			}
			if rt.controlStatus != -1 {
				code, resp := w.do(t, rt.method, w.tokens["admin_session"], rt.path, body)
				require.True(t, code >= 200 && code < 300, "control: the global admin must reach %s (%s), got %d: %.300s", rt.path, rt.site, code, resp)
				if rt.controlSeesCanary {
					require.Contains(t, resp, patGuardCanary, "control: the global admin must see the canary through %s, or the refusals prove nothing", rt.path)
				}
			}
			for name, token := range callers {
				code, resp := w.do(t, rt.method, token, rt.path, body)
				assert.Equal(t, http.StatusForbidden, code, "%s reached %s (%s): %.300s", name, rt.path, rt.site, resp)
				assert.NotContains(t, resp, patGuardCanary, "%s got canary data from %s (%s)", name, rt.path, rt.site)
			}
			if rt.unchanged != nil {
				rt.unchanged(t)
			}
		})
	}
}

func mustUserRoles(t *testing.T, w *patGuardWorld, userID uint) []*models.Role {
	t.Helper()
	roles, err := w.core.Storage().GetUserRoles(context.Background(), userID)
	require.NoError(t, err)
	return roles
}
