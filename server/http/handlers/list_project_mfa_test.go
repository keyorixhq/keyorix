// list_project_mfa_test.go — MFA-LIST-REST-1: the REST lists that can return rows of
// more than one project apply the per-project MFA policy (ADR-037) over the projects
// of the rows they return, as GET /secrets/{id} does for one row and the gRPC
// ListSecrets does for a list. Before, their route gate ran at project 0 (or not at
// all), where the MFA check is a no-op, so a session without a second factor read the
// metadata of an MFA-required project's secrets through the list (#G17's REST tail).
package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/server/http/handlers/reports"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// listMFARig holds two projects: 1 "guarded" (RequireMFA) and 2 "open". Each has a
// secret (read once, with a read quota, overdue for rotation), a never-read secret, a
// folder and a rotation policy, so every list under test returns a row of each
// project. Group 1 holds a share on each read secret. Every row of project 1 is named
// "guarded-…" (a share row carries secret_id 1) so a test can tell the guarded rows
// were really in the response.
type listMFARig struct {
	db      *gorm.DB
	secretH *SecretHandler
	shareH  *ShareHandler
	folderH *FolderHandler
	rotH    *RotationPolicyHandler
	calH    *reports.RotationCalendarHandler
}

const listMFAUserID = 1

func newListMFARig(t *testing.T) *listMFARig {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(models.AllTestModels()...))
	require.NoError(t, db.AutoMigrate(&models.SecretAccessLog{}, &models.RotationPolicy{}))

	now := time.Now()
	longAgo := now.Add(-200 * 24 * time.Hour)
	quota := 10
	require.NoError(t, db.Create(&models.User{ID: listMFAUserID, Username: "auditor", Email: "auditor@example.com"}).Error)
	require.NoError(t, db.Create(&models.Group{ID: 1, Name: "ops"}).Error)
	for _, p := range []struct {
		id   uint
		name string
		mfa  bool
	}{{1, "guarded", true}, {2, "open", false}} {
		require.NoError(t, db.Create(&models.Project{ID: p.id, Name: p.name, RequireMFA: p.mfa}).Error)
		require.NoError(t, db.Create(&models.Environment{ID: p.id, ProjectID: p.id, Name: p.name + "-env"}).Error)
		sec := &models.SecretNode{
			ID: p.id, Name: p.name + "-secret", ProjectID: p.id, EnvironmentID: p.id, IsSecret: true, Status: "active",
			Type: "password", OwnerID: listMFAUserID, LastRotatedAt: &longAgo, MaxReads: &quota,
		}
		require.NoError(t, db.Create(sec).Error)
		require.NoError(t, db.Create(&models.SecretNode{ // never read: the unused-secrets row
			ID: 20 + p.id, Name: p.name + "-unread", ProjectID: p.id, EnvironmentID: p.id, IsSecret: true, Status: "active",
			Type: "password", OwnerID: listMFAUserID,
		}).Error)
		require.NoError(t, db.Create(&models.SecretNode{
			ID: 10 + p.id, Name: p.name + "-folder", ProjectID: p.id, EnvironmentID: p.id, IsSecret: false, OwnerID: listMFAUserID,
		}).Error)
		require.NoError(t, db.Create(&models.RotationPolicy{
			Name: p.name + "-90d", Scope: "project", ProjectID: uintPtr(p.id), IntervalDays: 90, AlertDaysBefore: 14, IsActive: true,
		}).Error)
		require.NoError(t, db.Create(&models.ShareRecord{SecretID: p.id, OwnerID: listMFAUserID, RecipientID: 1, IsGroup: true, Permission: "read"}).Error)
		require.NoError(t, db.Create(&models.SecretAccessLog{SecretNodeID: p.id, AccessedBy: "auditor", AccessTime: now.Add(-time.Hour), Action: "read"}).Error)
	}

	cs := core.NewKeyorixCore(store.NewLocalStorage(db))
	require.NoError(t, cs.SetSecretNamePolicy(core.SecretNamePolicy{Enabled: true, Pattern: "^[A-Z][A-Z0-9_]*$"}))
	grantGlobalPermissions(t, cs, listMFAUserID, permSecretsRead, "audit.read")
	secretH, err := NewSecretHandler(cs)
	require.NoError(t, err)
	shareH, err := NewShareHandler(cs)
	require.NoError(t, err)
	return &listMFARig{
		db: db, secretH: secretH, shareH: shareH, folderH: NewFolderHandler(cs), rotH: NewRotationPolicyHandler(cs),
		calH: reports.NewRotationCalendarHandler(cs),
	}
}

// listMFAReq builds a GET carrying an interactive session (SessionAuth), with or
// without a confirmed second factor, as the auth middleware would populate it.
func listMFAReq(target string, secondFactor bool, chiParams map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	uc := &middleware.UserContext{
		UserID: listMFAUserID, Username: "auditor", SessionAuth: true, MFAEnabled: secondFactor, SessionSecondFactor: secondFactor,
	}
	ctx := context.WithValue(r.Context(), middleware.GetUserContextKey(), uc)
	if len(chiParams) > 0 {
		rctx := chi.NewRouteContext()
		for k, v := range chiParams {
			rctx.URLParams.Add(k, v)
		}
		ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	}
	return r.WithContext(ctx)
}

type listMFACase struct {
	name    string
	target  string
	params  map[string]string
	handle  func(*listMFARig) http.HandlerFunc
	filters bool   // honours ?project_id=
	marker  string // what a guarded row looks like in the body; "" = "guarded-"
}

func (c listMFACase) guardedMarker() string {
	if c.marker == "" {
		return "guarded-"
	}
	return c.marker
}

func listMFACases() []listMFACase {
	// The window is relative to the clock and only needs to span the seeded
	// rotation policies; no pass/fail decision depends on the date itself.
	from, to := time.Now().AddDate(-1, 0, 0), time.Now().AddDate(1, 0, 0)
	calendar := fmt.Sprintf("/api/v1/rotation-calendar?from=%04d-%02d-%02d&to=%04d-%02d-%02d",
		from.Year(), from.Month(), from.Day(), to.Year(), to.Month(), to.Day())
	return []listMFACase{
		{name: "GET /secrets", target: "/api/v1/secrets", handle: func(r *listMFARig) http.HandlerFunc { return r.secretH.ListSecrets }, filters: true},
		{name: "GET /groups/{id}/shared-secrets", target: "/api/v1/groups/1/shared-secrets", params: map[string]string{"id": "1"}, handle: func(r *listMFARig) http.HandlerFunc { return r.shareH.ListGroupSharedSecrets }},
		{name: "GET /groups/{id}/shares", target: "/api/v1/groups/1/shares", params: map[string]string{"id": "1"}, handle: func(r *listMFARig) http.HandlerFunc { return r.shareH.ListGroupShares }, marker: `"secret_id":1,`},
		{name: "GET /secrets/quota-report", target: "/api/v1/secrets/quota-report", handle: func(r *listMFARig) http.HandlerFunc { return r.secretH.GetQuotaReport }},
		{name: "GET /secrets/inventory.csv", target: "/api/v1/secrets/inventory.csv", handle: func(r *listMFARig) http.HandlerFunc { return r.secretH.DeploymentSecretsInventoryCSV }},
		{name: "GET /secrets/name-conformance", target: "/api/v1/secrets/name-conformance", handle: func(r *listMFARig) http.HandlerFunc { return r.secretH.DeploymentSecretNameConformance }},
		{name: "GET /secrets/usage/most-accessed", target: "/api/v1/secrets/usage/most-accessed", handle: func(r *listMFARig) http.HandlerFunc { return r.secretH.UsageMostAccessed }, filters: true},
		{name: "GET /secrets/usage/unused", target: "/api/v1/secrets/usage/unused", handle: func(r *listMFARig) http.HandlerFunc { return r.secretH.UsageUnused }, filters: true},
		{name: "GET /folders", target: "/api/v1/folders", handle: func(r *listMFARig) http.HandlerFunc { return r.folderH.ListFolders }, filters: true},
		{name: "GET /rotation-policies", target: "/api/v1/rotation-policies", handle: func(r *listMFARig) http.HandlerFunc { return r.rotH.List }, filters: true},
		{name: "GET /rotation-policies/evaluate", target: "/api/v1/rotation-policies/evaluate", handle: func(r *listMFARig) http.HandlerFunc { return r.rotH.Evaluate }, filters: true},
		{name: "GET /rotation-policies/status", target: "/api/v1/rotation-policies/status", handle: func(r *listMFARig) http.HandlerFunc { return r.rotH.Status }, filters: true},
		{name: "GET /rotation-calendar", target: calendar, handle: func(r *listMFARig) http.HandlerFunc { return r.calH.Get }, filters: true},
	}
}

func withProjectID(target, id string) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "project_id=" + id
}

func serveListMFA(rig *listMFARig, c listMFACase, target string, secondFactor bool) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c.handle(rig)(w, listMFAReq(target, secondFactor, c.params))
	return w
}

func requireProjectMFARefusal(t *testing.T, c listMFACase, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	require.Equal(t, "ProjectMFARequired", body.Error)
	require.NotContains(t, w.Body.String(), c.guardedMarker(), "a refusal must not carry any row")
}

// TestListProjectMFA_RefusesSessionWithoutSecondFactor: a session without a second
// factor gets 403 ProjectMFARequired from every list that would return a row of the
// MFA-required project, and the same session with a second factor gets 200 with that
// row. The guarded row really is in the 200 body, so the 403 is about the row.
func TestListProjectMFA_RefusesSessionWithoutSecondFactor(t *testing.T) {
	rig := newListMFARig(t)
	for _, c := range listMFACases() {
		t.Run(c.name, func(t *testing.T) {
			ok := serveListMFA(rig, c, c.target, true)
			require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
			require.Contains(t, ok.Body.String(), c.guardedMarker(), "the fixture must put a guarded row in the list")

			requireProjectMFARefusal(t, c, serveListMFA(rig, c, c.target, false))
		})
	}
}

// TestListProjectMFA_ProjectFilter: with ?project_id= the named project decides. The
// open project's list is served to a session without a second factor (the guarded
// rows are filtered out, so nothing of project 1 is disclosed), and the guarded
// project's list is refused.
func TestListProjectMFA_ProjectFilter(t *testing.T) {
	rig := newListMFARig(t)
	for _, c := range listMFACases() {
		if !c.filters {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			open := serveListMFA(rig, c, withProjectID(c.target, "2"), false)
			require.Equal(t, http.StatusOK, open.Code, open.Body.String())
			require.Contains(t, open.Body.String(), "open-")
			require.NotContains(t, open.Body.String(), "guarded-")

			requireProjectMFARefusal(t, c, serveListMFA(rig, c, withProjectID(c.target, "1"), false))
		})
	}
}

// TestListProjectMFA_ProjectWithoutRequireMFAUnaffected: with no project requiring
// MFA, a session without a second factor gets the full list as before.
func TestListProjectMFA_ProjectWithoutRequireMFAUnaffected(t *testing.T) {
	rig := newListMFARig(t)
	require.NoError(t, rig.db.Model(&models.Project{}).Where("id = ?", 1).Update("require_mfa", false).Error)
	for _, c := range listMFACases() {
		t.Run(c.name, func(t *testing.T) {
			w := serveListMFA(rig, c, c.target, false)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), c.guardedMarker())
		})
	}
}

// TestListProjectMFA_NonInteractiveCallerExempt: a caller that is not an interactive
// session (PAT, machine token) is outside ADR-037, on the lists as on GET /secrets/{id}.
func TestListProjectMFA_NonInteractiveCallerExempt(t *testing.T) {
	rig := newListMFARig(t)
	for _, c := range listMFACases() {
		t.Run(c.name, func(t *testing.T) {
			r := listMFAReq(c.target, false, c.params)
			r.Context().Value(middleware.GetUserContextKey()).(*middleware.UserContext).SessionAuth = false
			w := httptest.NewRecorder()
			c.handle(rig)(w, r)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), c.guardedMarker())
		})
	}
}

// TestListProjectMFA_UsageRowInDeletedEnvironment: a usage-report row is checked
// against its secret's project, not its environment's. A suspended secret survives the
// deletion of its environment (DeleteEnvironment refuses only while active secrets
// remain), and the usage queries still return it. Mapped through the environment, that
// row resolved to no project and was served to a session without a second factor, while
// GET /secrets/{id} refuses the same session (review of #6178, F1).
func TestListProjectMFA_UsageRowInDeletedEnvironment(t *testing.T) {
	rig := newListMFARig(t)
	require.NoError(t, rig.db.Where("project_id = ?", 2).Delete(&models.SecretNode{}).Error)
	require.NoError(t, rig.db.Model(&models.SecretNode{}).Where("project_id = ? AND is_secret = ?", 1, true).Update("status", "suspended").Error)
	require.NoError(t, rig.db.Delete(&models.Environment{}, 1).Error)
	for _, c := range listMFACases() {
		if !strings.HasPrefix(c.name, "GET /secrets/usage/") {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			ok := serveListMFA(rig, c, c.target, true)
			require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
			require.Contains(t, ok.Body.String(), "guarded-", "the fixture must put the orphaned row in the report")

			requireProjectMFARefusal(t, c, serveListMFA(rig, c, c.target, false))
		})
	}
}
