package handlers

// sod_grant_refusal_status_test.go — CORE-REFUSAL-TAILS-1 item 1: a grant that a
// separation-of-duties policy refuses is an authorization refusal, so every route
// that reaches the preventive gate answers 403 with the refusal text, never 400
// or 500.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestSoDGrantRefusalRoutesAnswer403(t *testing.T) {
	fw := newFoldWorld(t)
	ctx := t.Context()
	local := fw.local

	perm := func(name string) *models.Permission {
		res, act, _ := strings.Cut(name, ".")
		p, err := local.CreatePermission(ctx, &models.Permission{Name: name, Resource: res, Action: act})
		require.NoError(t, err)
		return p
	}
	role := func(name string, p *models.Permission) *models.Role {
		fn, err := identity.NewFoldedName(name)
		require.NoError(t, err)
		r, err := local.CreateRole(ctx, fn, "")
		require.NoError(t, err)
		require.NoError(t, local.AssignPermissionToRole(ctx, r.ID, p.ID))
		return r
	}
	readRole := role("sod-read", perm("secrets.read"))
	writeRole := role("sod-write", perm("secrets.write"))
	require.NoError(t, fw.db.Create(&models.SoDPolicy{Name: "read-vs-write", PermissionA: "secrets.read", PermissionB: "secrets.write"}).Error)

	proj := &models.Project{Name: "sod-refusal-proj"}
	require.NoError(t, fw.db.Create(proj).Error)
	target, err := local.CreateUser(ctx, &models.User{
		Username: "sod-target", UsernameFolded: "sod-target", Email: "sod-target@example.com", EmailFolded: "sod-target@example.com",
		IsActive: true, AccountState: "active",
	})
	require.NoError(t, err)
	// The target already holds the read half, directly and at the project.
	require.NoError(t, local.AssignRole(ctx, target.ID, readRole.ID, corestorage.Scope{ProjectID: proj.ID}))

	grp := &models.Group{Name: "sod-refusal-group", NameFolded: "sod-refusal-group"}
	require.NoError(t, fw.db.Create(grp).Error)
	require.NoError(t, fw.db.Create(&models.GroupRole{GroupID: grp.ID, RoleID: writeRole.ID, ProjectID: proj.ID}).Error)

	machine, err := fw.cs.CreateMachineIdentity(ctx, proj.ID, "sod-refusal-machine", "service", "", "", fw.admin.ID, 0)
	require.NoError(t, err)
	require.NoError(t, fw.db.Create(&models.MachineIdentityRole{MachineIdentityID: machine.ID, RoleID: readRole.ID, ProjectID: proj.ID}).Error)

	cat := NewCatalogHandler(fw.cs)
	groups, err := NewGroupHandler(fw.cs)
	require.NoError(t, err)
	rbac := NewRBACHandler(fw.cs)
	pid, tid, gid, wid := suID(proj.ID), suID(target.ID), suID(grp.ID), suID(writeRole.ID)

	routes := []struct {
		name string
		call func() *httptest.ResponseRecorder
	}{
		{"POST /user-roles", func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			rbac.AssignRole(w, suReq(http.MethodPost, `{"user_id":`+tid+`,"role_id":`+wid+`,"project_id":`+pid+`}`, nil))
			return w
		}},
		{"POST /groups/{id}/members", func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			groups.AddGroupMember(w, suReq(http.MethodPost, `{"user_id":`+tid+`,"project_id":`+pid+`}`, map[string]string{"id": gid}))
			return w
		}},
		{"POST /projects/{id}/machine-identities/{machineId}/roles", func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			cat.GrantMachineRole(w, suReq(http.MethodPost, `{"role_id":`+wid+`}`, map[string]string{"id": pid, "machineId": suID(machine.ID)}))
			return w
		}},
	}
	for _, rt := range routes {
		t.Run(rt.name, func(t *testing.T) {
			w := rt.call()
			require.Equal(t, http.StatusForbidden, w.Code, "an SoD refusal is a 403, got %d: %s", w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "separation-of-duties", "the refusal text reaches the client")
		})
	}
}
