package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestSCIM_GroupOwnershipMatrix drives every SCIM group operation that takes or
// returns a group against a native group and a SCIM-managed one (#5370, #5363). A
// group is SCIM-managed only when POST /scim/v2/Groups made it (groups.scim_managed);
// every other group, an IdP-created group from before the column included, is native.
//
// On a native group every operation answers byte for byte like the same operation on a
// group id that does not exist (no existence oracle), the list neither shows nor counts
// it, and the group's name, its deletion state and its members stay as they were. On a
// SCIM-managed group the operation takes effect. TestSCIM_OwnershipMatrixCoversEveryHandler
// counts the handlers named here as covered.
//
// Each world holds one group named groupOwnName with one SCIM-created member (member)
// and a second SCIM-created account that is not a member (other).
//
// The same matrix runs on SQLite and, with KEYORIX_TEST_PG_DSN, on a PostgreSQL schema
// built by the production storage factory (PG-PROOF-PILOT-1).
func TestSCIM_GroupOwnershipMatrix(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { runGroupOwnershipMatrix(t, newOwnershipEnv) })
	t.Run("postgres", func(t *testing.T) { runGroupOwnershipMatrix(t, newOwnershipEnvPostgres) })
}

func runGroupOwnershipMatrix(t *testing.T, newEnv func(*testing.T) *ownershipEnv) {
	for _, op := range scimGroupOwnershipOps() {
		for _, managed := range []bool{false, true} {
			kind := "native"
			if managed {
				kind = "scimManaged"
			}
			t.Run(op.name+"/"+kind, func(t *testing.T) {
				w := newGroupOwnWorld(t, newEnv(t), managed)
				before := w.state()
				got := op.run(w, w.gid)
				if managed {
					op.assertManaged(t, w, got)
					return
				}
				if op.assertNative != nil {
					op.assertNative(t, w, got)
				} else {
					ref := op.run(w, idStr(ownershipMissingID))
					assert.Equal(t, ref.Code, got.Code, "%s on a native group must answer like a missing id (status); body=%s", op.name, got.Body.String())
					assert.Equal(t, ref.Body.String(), got.Body.String(), "%s on a native group must answer like a missing id (body)", op.name)
				}
				assert.Equal(t, before, w.state(), "%s must not change a native group or its members", op.name)
			})
		}
	}
}

// newOwnershipEnvPostgres is newOwnershipEnv on a PostgreSQL schema built by the
// production storage factory; it skips without KEYORIX_TEST_PG_DSN.
func newOwnershipEnvPostgres(t *testing.T) *ownershipEnv {
	t.Helper()
	cfg := scimNameCollisionConfig(t, "postgres")
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	st, err := appstorage.NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err)
	ls, ok := st.(*store.LocalStorage)
	require.True(t, ok, "%T", st)
	t.Cleanup(func() { _ = ls.Close() })
	db := ls.DB()
	require.NoError(t, db.Where(models.Role{Name: "system_viewer"}).FirstOrCreate(&models.Role{Name: "system_viewer"}).Error)
	return &ownershipEnv{t: t, h: NewSCIMHandler(core.NewKeyorixCore(st)), db: db, ls: ls}
}

const groupOwnName = "eng"

type groupOwnWorld struct {
	*ownershipEnv
	gid, member, other string
}

type groupOwnState struct {
	Name    string
	Deleted bool
	Members []uint
}

func newGroupOwnWorld(t *testing.T, e *ownershipEnv, managed bool) *groupOwnWorld {
	t.Helper()
	scimUser := func(email string) string {
		w := e.do(http.MethodPost, "/scim/v2/Users", "", `{"userName":"`+email+`","externalId":"00u-`+email+`","active":true}`, e.h.CreateUser)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		return decodeSCIM(t, w)["id"].(string)
	}
	w := &groupOwnWorld{ownershipEnv: e, member: scimUser("member@corp.com"), other: scimUser("other@corp.com")}
	if managed {
		r := e.do(http.MethodPost, "/scim/v2/Groups", "", `{"displayName":"`+groupOwnName+`"}`, e.h.CreateGroup)
		require.Equal(t, http.StatusCreated, r.Code, r.Body.String())
		w.gid = decodeSCIM(t, r)["id"].(string)
	} else {
		g := &models.Group{Name: groupOwnName, NameFolded: groupOwnName}
		require.NoError(t, e.db.Create(g).Error)
		w.gid = idStr(g.ID)
	}
	require.NoError(t, e.db.Exec("INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)", w.member, w.gid).Error)
	var g models.Group
	require.NoError(t, e.db.First(&g, w.gid).Error)
	require.Equal(t, managed, g.SCIMManaged, "premise: the group's marker is what the world says")
	return w
}

func (w *groupOwnWorld) state() groupOwnState {
	w.t.Helper()
	var g models.Group
	require.NoError(w.t, w.db.Unscoped().First(&g, w.gid).Error)
	var members []uint
	require.NoError(w.t, w.db.Model(&models.UserGroup{}).Where("group_id = ?", w.gid).Order("user_id").Pluck("user_id", &members).Error)
	return groupOwnState{Name: g.Name, Deleted: g.DeletedAt.Valid, Members: members}
}

func (w *groupOwnWorld) memberIDs() []string {
	w.t.Helper()
	var out []string
	for _, id := range w.state().Members {
		out = append(out, idStr(id))
	}
	return out
}

type scimGroupOwnershipOp struct {
	name    string
	handler string // the *SCIMHandler method this row covers
	run     func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder
	// assertManaged checks the effect on a SCIM-managed group.
	assertManaged func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder)
	// assertNative overrides the default "same answer as a missing group id" check;
	// the unchanged-state check runs either way.
	assertNative func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder)
}

func scimGroupOwnershipOps() []scimGroupOwnershipOp {
	groupPath := func(gid string) string { return "/scim/v2/Groups/" + gid }
	patch := func(w *groupOwnWorld, gid, ops string) *httptest.ResponseRecorder {
		return w.do(http.MethodPatch, groupPath(gid), gid, `{"Operations":[`+ops+`]}`, w.h.PatchGroup)
	}
	ok := func(t *testing.T, got *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	}
	filterTarget := func(name string) string {
		return "/scim/v2/Groups?filter=" + url.QueryEscape(`displayName eq "`+name+`"`)
	}
	listOne := func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
		ok(t, got)
		body := decodeSCIM(t, got)
		assert.EqualValues(t, 1, body["totalResults"])
		res := body["Resources"].([]any)
		require.Len(t, res, 1)
		assert.Equal(t, w.gid, res[0].(map[string]any)["id"])
	}

	return []scimGroupOwnershipOp{
		{
			name: "get", handler: "GetGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return w.do(http.MethodGet, groupPath(gid), gid, "", w.h.GetGroup)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				assert.Equal(t, w.gid, decodeSCIM(t, got)["id"])
				assert.Contains(t, got.Body.String(), `"value":"`+w.member+`"`)
			},
		},
		{
			// #5363: the paged list neither shows nor counts a native group.
			name: "listPage", handler: "ListGroups",
			run: func(w *groupOwnWorld, _ string) *httptest.ResponseRecorder {
				return w.do(http.MethodGet, "/scim/v2/Groups", "", "", w.h.ListGroups)
			},
			assertManaged: listOne,
			assertNative: func(t *testing.T, _ *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				body := decodeSCIM(t, got)
				assert.EqualValues(t, 0, body["totalResults"], "the list must not count a native group")
				assert.Empty(t, body["Resources"])
				assert.NotContains(t, got.Body.String(), groupOwnName)
			},
		},
		{
			// #5363: filtering by a native group's name answers like a name no group has.
			name: "listFilter", handler: "ListGroups",
			run: func(w *groupOwnWorld, _ string) *httptest.ResponseRecorder {
				return w.do(http.MethodGet, filterTarget(groupOwnName), "", "", w.h.ListGroups)
			},
			assertManaged: listOne,
			assertNative: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ref := w.do(http.MethodGet, filterTarget("nobody"), "", "", w.h.ListGroups)
				assert.Equal(t, ref.Code, got.Code, got.Body.String())
				assert.Equal(t, ref.Body.String(), got.Body.String(), "a native group's name must filter like a name no group has")
			},
		},
		{
			name: "putRename", handler: "ReplaceGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return w.do(http.MethodPut, groupPath(gid), gid, groupMemberBody("renamed", w.member), w.h.ReplaceGroup)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				assert.Equal(t, "renamed", w.state().Name)
				assert.Equal(t, []string{w.member}, w.memberIDs())
			},
		},
		{
			name: "putDropsMember", handler: "ReplaceGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return w.do(http.MethodPut, groupPath(gid), gid, `{"displayName":"`+groupOwnName+`","members":[]}`, w.h.ReplaceGroup)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				assert.Empty(t, w.memberIDs())
			},
		},
		{
			name: "patchRename", handler: "PatchGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return patch(w, gid, `{"op":"replace","path":"displayName","value":"renamed"}`)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				assert.Equal(t, "renamed", w.state().Name)
			},
		},
		{
			name: "patchAddMember", handler: "PatchGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return patch(w, gid, `{"op":"add","path":"members","value":[{"value":"`+w.other+`"}]}`)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				assert.True(t, slices.Contains(w.memberIDs(), w.other))
			},
		},
		{
			name: "patchRemoveMember", handler: "PatchGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return patch(w, gid, `{"op":"remove","path":"members[value eq \"`+w.member+`\"]"}`)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				assert.Empty(t, w.memberIDs())
			},
		},
		{
			name: "patchReplaceMembers", handler: "PatchGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return patch(w, gid, `{"op":"replace","path":"members","value":[{"value":"`+w.other+`"}]}`)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				ok(t, got)
				assert.Equal(t, []string{w.other}, w.memberIDs())
			},
		},
		{
			name: "delete", handler: "DeleteGroup",
			run: func(w *groupOwnWorld, gid string) *httptest.ResponseRecorder {
				return w.do(http.MethodDelete, groupPath(gid), gid, "", w.h.DeleteGroup)
			},
			assertManaged: func(t *testing.T, w *groupOwnWorld, got *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusNoContent, got.Code, got.Body.String())
				assert.True(t, w.state().Deleted)
			},
		},
	}
}
