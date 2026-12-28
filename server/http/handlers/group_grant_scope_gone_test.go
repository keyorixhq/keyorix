package handlers

// group_grant_scope_gone_test.go — REVIEW-6166 LOW-3.
//
// #6166 made the user role grants refuse a missing or soft-deleted project or
// environment (storage.ErrParentDeleted, answered 409 errGrantScopeGone). The group
// grant, POST /api/v1/groups/{id}/roles, did not: it wrote the group_roles row at a
// project that does not exist or is deleted. It now refuses with the same 409.

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAssignRoleToGroup_GrantAtDeletedOrMissingScopeIs409(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	h := NewRBACHandler(cs)

	proj := &models.Project{Name: "gone-group-proj"}
	require.NoError(t, db.Create(proj).Error)
	liveProj := &models.Project{Name: "live-group-proj"}
	require.NoError(t, db.Create(liveProj).Error)
	group := &models.Group{Name: "gone-group"}
	require.NoError(t, db.Create(group).Error)
	role := &models.Role{Name: "gone_group_role", NameFolded: "gone_group_role"}
	require.NoError(t, db.Create(role).Error)
	gid := strconv.FormatUint(uint64(group.ID), 10)

	assign := func(body string) *httptest.ResponseRecorder {
		r := withChiParam(withUserCtx(jsonReq(t, http.MethodPost, "/api/v1/groups/"+gid+"/roles", body)), "id", gid)
		w := httptest.NewRecorder()
		h.AssignRoleToGroup(w, r)
		return w
	}
	rid := strconv.FormatUint(uint64(role.ID), 10)
	body := func(projectID, envID uint, extra string) string {
		return `{"role_id":` + rid + `,"project_id":` + strconv.FormatUint(uint64(projectID), 10) +
			`,"environment_id":` + strconv.FormatUint(uint64(envID), 10) + extra + `}`
	}

	// Control: a grant at a live project is written, so the refusals below are not a
	// test that can never see a 201.
	require.Equal(t, http.StatusCreated, assign(body(liveProj.ID, 0, "")).Code)

	require.NoError(t, db.Delete(proj).Error)

	const expiry = `,"expires_at":"2099-01-01T00:00:00Z"`
	t.Run("permanent/soft-deleted project", func(t *testing.T) { requireGrantScopeGone409(t, assign(body(proj.ID, 0, ""))) })
	t.Run("permanent/missing project", func(t *testing.T) { requireGrantScopeGone409(t, assign(body(4242, 0, ""))) })
	t.Run("time-bound/soft-deleted project", func(t *testing.T) { requireGrantScopeGone409(t, assign(body(proj.ID, 0, expiry))) })
	t.Run("time-bound/missing project", func(t *testing.T) { requireGrantScopeGone409(t, assign(body(4242, 0, expiry))) })

	var grants int64
	require.NoError(t, db.Model(&models.GroupRole{}).Where("group_id = ? AND project_id IN ?", group.ID, []uint{proj.ID, 4242}).Count(&grants).Error)
	assert.Zero(t, grants, "a refused group grant writes no row at the gone project")
}
