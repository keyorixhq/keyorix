package handlers

// grant_scope_gone_409_test.go — REVFIX-6166-1 (review MEDIUM-1 on #6166).
//
// INFOSEC-LIVENESS-RECHECK-1 made the store refuse a role grant at a missing or
// soft-deleted project, and a dynamic-secret config enable under a deleted project, with
// storage.ErrParentDeleted. The routes with their own error switch did not know that
// sentinel: AddProjectMember, UpdateProjectMember and the membership activate answered
// 500 "internal error", the
// access-request approve answered 500 when the refusal came from the grant's own
// transaction, and SetConfigEnabled answered 400. Each is a state conflict: 409 with a
// client-safe text, like the routes on the shared classifier.

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// grantScopeGoneText is the client text of the refusal, pinned here as a literal so a
// reworded errGrantScopeGone is a deliberate change.
const grantScopeGoneText = "cannot grant the role: the project or environment does not exist or is deleted"

func requireGrantScopeGone409(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), grantScopeGoneText)
	assert.NotContains(t, w.Body.String(), "internal error")
}

func TestProjectMemberRoutes_GrantAtDeletedOrMissingProjectIs409(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	h := NewCatalogHandler(cs)

	proj := &models.Project{Name: "gone-proj"}
	require.NoError(t, db.Create(proj).Error)
	member := &models.User{Username: "gone-member", Email: "gone-member@example.com"}
	require.NoError(t, db.Create(member).Error)
	role := &models.Role{Name: "gone_role", NameFolded: "gone_role"}
	require.NoError(t, db.Create(role).Error)
	pid := strconv.FormatUint(uint64(proj.ID), 10)
	uid := strconv.FormatUint(uint64(member.ID), 10)

	add := func(projectID string) *httptest.ResponseRecorder {
		r := withChiParam(withUserCtx(jsonReq(t, http.MethodPost, "/api/v1/projects/"+projectID+"/members",
			`{"user_id":`+uid+`,"role":"gone_role"}`)), "id", projectID)
		w := httptest.NewRecorder()
		h.AddProjectMember(w, r)
		return w
	}
	update := func(projectID string) *httptest.ResponseRecorder {
		r := withChiParams(withUserCtx(jsonReq(t, http.MethodPut, "/api/v1/projects/"+projectID+"/members/"+uid,
			`{"role":"gone_role"}`)), map[string]string{"id": projectID, "userId": uid})
		w := httptest.NewRecorder()
		h.UpdateProjectMember(w, r)
		return w
	}

	activate := func(projectID string, m *models.ProjectMembership) *httptest.ResponseRecorder {
		mid := strconv.FormatUint(uint64(m.ID), 10)
		r := withChiParams(withUserCtx(jsonReq(t, http.MethodPut, "/api/v1/projects/"+projectID+"/memberships/"+mid,
			`{"action":"activate"}`)), map[string]string{"id": projectID, "membershipId": mid})
		w := httptest.NewRecorder()
		h.TransitionMembership(w, r)
		return w
	}
	// Activating a membership grants its role and has no project pre-check of its own.
	membership := &models.ProjectMembership{ProjectID: proj.ID, UserID: member.ID, Role: "gone_role", State: core.MembershipProvisioned, InvitedAt: time.Now()}
	require.NoError(t, db.Create(membership).Error)

	require.NoError(t, db.Delete(proj).Error)

	t.Run("TransitionMembership activate/soft-deleted project", func(t *testing.T) { requireGrantScopeGone409(t, activate(pid, membership)) })
	t.Run("AddProjectMember/soft-deleted project", func(t *testing.T) { requireGrantScopeGone409(t, add(pid)) })
	t.Run("AddProjectMember/missing project", func(t *testing.T) { requireGrantScopeGone409(t, add("4242")) })
	t.Run("UpdateProjectMember/soft-deleted project", func(t *testing.T) { requireGrantScopeGone409(t, update(pid)) })
	t.Run("UpdateProjectMember/missing project", func(t *testing.T) { requireGrantScopeGone409(t, update("4242")) })

	var grants int64
	require.NoError(t, db.Model(&models.UserRole{}).Where("user_id = ?", member.ID).Count(&grants).Error)
	assert.Zero(t, grants, "a refused grant writes nothing")
}

// The approve pre-check reads the project before the grant transaction; a delete that
// commits in between is refused by the grant itself (C13). The fault stands in for that
// refusal at the grant call, with the store's own sentinel and text.
func TestResolveAccessRequest_GrantRefusedParentDeletedIs409(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	faulty := faultstorage.NewFaultyStorage(cs.Storage(), nil)
	h := NewCatalogHandler(core.NewKeyorixCore(faulty))

	proj := &models.Project{Name: "race-proj"}
	require.NoError(t, db.Create(proj).Error)
	requester := &models.User{Username: "race-requester", Email: "race-requester@example.com"}
	require.NoError(t, db.Create(requester).Error)
	require.NoError(t, db.Create(&models.Role{Name: "race_role", NameFolded: "race_role"}).Error)
	req := &models.AccessRequest{ProjectID: proj.ID, UserID: requester.ID, SuggestedRole: "race_role", State: core.AccessRequestPending, CreatedAt: time.Now()}
	require.NoError(t, db.Create(req).Error)
	pid := strconv.FormatUint(uint64(proj.ID), 10)
	rid := strconv.FormatUint(uint64(req.ID), 10)

	faulty.Arm(&faultstorage.FaultSpec{Method: "AssignRole", NthCall: 1, Kind: faultstorage.KindError,
		Err: corestorage.Typed(corestorage.ErrParentDeleted, "cannot grant the role: the project does not exist or is deleted", nil)})
	r := withChiParams(withUserCtx(jsonReq(t, http.MethodPut, "/api/v1/projects/"+pid+"/access-requests/"+rid,
		`{"action":"approve"}`)), map[string]string{"id": pid, "requestId": rid})
	w := httptest.NewRecorder()
	h.ResolveAccessRequest(w, r)
	require.True(t, faulty.Fired(), "the approval's grant must be reached")
	faulty.Arm(nil)
	requireGrantScopeGone409(t, w)

	var after models.AccessRequest
	require.NoError(t, db.First(&after, req.ID).Error)
	assert.Equal(t, core.AccessRequestPending, after.State, "the refused approval rolls back; the request stays pending")
}

// The enable pre-check reads the project before the write; a delete that commits in
// between is refused by TransitionDynamicSecretConfigDisabled itself (C1).
func TestSetConfigEnabled_EnableRefusedParentDeletedIs409(t *testing.T) {
	_, _, db := freshFolderFixture(t)
	require.NoError(t, db.AutoMigrate(&models.DynamicSecretConfig{}, &models.DynamicSecretLease{}))
	cfg := &models.DynamicSecretConfig{Name: "c", ProjectID: 1, EnvironmentID: 10, BackendType: "postgres", Disabled: true}
	require.NoError(t, db.Create(cfg).Error)
	faulty := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), nil)
	h := NewDynamicSecretHandler(core.NewKeyorixCore(faulty))
	cfgID := fmt.Sprint(cfg.ID)

	const refusal = "cannot enable the dynamic-secret config: its project is deleted — restore the project first"
	faulty.Arm(&faultstorage.FaultSpec{Method: "TransitionDynamicSecretConfigDisabled", NthCall: 1, Kind: faultstorage.KindError,
		Err: corestorage.Typed(corestorage.ErrParentDeleted, refusal, nil)})
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/dynamic-secrets/configs/"+cfgID+"/enabled", bytes.NewBufferString(`{"enabled":true}`))
	w := httptest.NewRecorder()
	h.SetConfigEnabled(w, withFolderAdminCtx(withChiParam(r, "id", cfgID)))
	require.True(t, faulty.Fired(), "the enable's transition must be reached")
	faulty.Arm(nil)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), refusal)
}
