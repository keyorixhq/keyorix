// scim_group_member_ownership_test.go — #5370 / #5363 over HTTP. SCIM group writes
// remove only the members SCIM manages, and group reads render only those members;
// a group SCIM did not create is out of its reach altogether. It covers four cases: a
// native user in a SCIM group, a SCIM user in a SCIM group, a SCIM user next to a
// native one in a SCIM group, and any user in a native group. A native member, and a
// native group, must be indistinguishable from an id that is not there, for every
// answer the token sees.
package handlers

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const groupOwnMissingID = "4242"

type groupOwnEnv struct {
	t  *testing.T
	h  *SCIMHandler
	db *gorm.DB
}

func newGroupOwnEnv(t *testing.T) *groupOwnEnv {
	t.Helper()
	h, db := setupSCIMTest(t)
	return &groupOwnEnv{t: t, h: h, db: db}
}

func (e *groupOwnEnv) do(method, target, id, body string, fn http.HandlerFunc) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader([]byte(body)))
	if id != "" {
		req = withID(req, id)
	}
	w := httptest.NewRecorder()
	fn(w, req)
	return w
}

func (e *groupOwnEnv) nativeUser(name string) string {
	e.t.Helper()
	email := name + "@corp.com"
	u := &models.User{Username: name, UsernameFolded: name, Email: email, EmailFolded: email, IsActive: true, AccountState: "active"}
	require.NoError(e.t, e.db.Create(u).Error)
	return idStr(u.ID)
}

func (e *groupOwnEnv) scimUser(name string) string {
	e.t.Helper()
	w := e.do(http.MethodPost, "/scim/v2/Users", "",
		`{"userName":"`+name+`@corp.com","externalId":"00u-`+name+`","active":true}`, e.h.CreateUser)
	require.Equal(e.t, http.StatusCreated, w.Code, w.Body.String())
	return decodeSCIM(e.t, w)["id"].(string)
}

// nativeGroup creates a group outside SCIM (as the UI does) holding the given users.
func (e *groupOwnEnv) nativeGroup(name string, userIDs ...string) string {
	e.t.Helper()
	g := &models.Group{Name: name, NameFolded: name}
	require.NoError(e.t, e.db.Create(g).Error)
	for _, id := range userIDs {
		e.addRow(idStr(g.ID), id)
	}
	return idStr(g.ID)
}

// scimGroup creates a group through SCIM POST, then gives it the given members
// directly (a native user can join a SCIM group only outside SCIM, as the UI does).
func (e *groupOwnEnv) scimGroup(name string, userIDs ...string) string {
	e.t.Helper()
	w := e.do(http.MethodPost, "/scim/v2/Groups", "", fmt.Sprintf(`{"displayName":%q}`, name), e.h.CreateGroup)
	require.Equal(e.t, http.StatusCreated, w.Code, w.Body.String())
	gid := decodeSCIM(e.t, w)["id"].(string)
	for _, id := range userIDs {
		e.addRow(gid, id)
	}
	return gid
}

func (e *groupOwnEnv) addRow(gid, uid string) {
	e.t.Helper()
	require.NoError(e.t, e.db.Exec("INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)", uid, gid).Error)
}

func (e *groupOwnEnv) isMember(gid, uid string) bool {
	e.t.Helper()
	var n int64
	require.NoError(e.t, e.db.Model(&models.UserGroup{}).Where("user_id = ? AND group_id = ?", uid, gid).Count(&n).Error)
	return n == 1
}

func (e *groupOwnEnv) get(gid string) *httptest.ResponseRecorder {
	return e.do(http.MethodGet, "/scim/v2/Groups/"+gid, gid, "", e.h.GetGroup)
}

func (e *groupOwnEnv) list() *httptest.ResponseRecorder {
	return e.do(http.MethodGet, "/scim/v2/Groups", "", "", e.h.ListGroups)
}

func (e *groupOwnEnv) patchMembers(gid, op, uid string) *httptest.ResponseRecorder {
	var body string
	if op == "remove" {
		body = `{"Operations":[{"op":"remove","path":"members[value eq \"` + uid + `\"]"}]}`
	} else {
		body = `{"Operations":[{"op":"` + op + `","path":"members","value":[{"value":"` + uid + `"}]}]}`
	}
	return e.do(http.MethodPatch, "/scim/v2/Groups/"+gid, gid, body, e.h.PatchGroup)
}

func (e *groupOwnEnv) put(gid, name string, uids ...string) *httptest.ResponseRecorder {
	members := ""
	for i, id := range uids {
		if i > 0 {
			members += ","
		}
		members += `{"value":"` + id + `"}`
	}
	return e.do(http.MethodPut, "/scim/v2/Groups/"+gid, gid, fmt.Sprintf(`{"displayName":%q,"members":[%s]}`, name, members), e.h.ReplaceGroup)
}

func sameAnswer(t *testing.T, want, got *httptest.ResponseRecorder, what string) {
	t.Helper()
	assert.Equal(t, want.Code, got.Code, "%s: status must match the missing-id answer; body=%s", what, got.Body.String())
	assert.Equal(t, want.Body.String(), got.Body.String(), "%s: body must match the missing-id answer", what)
}

// Case 1: a native user in a SCIM group. SCIM neither sees nor changes the membership.
func TestSCIMGroupOwnershipHTTP_NativeUserInSCIMGroup(t *testing.T) {
	e := newGroupOwnEnv(t)
	native := e.nativeUser("local")
	gid := e.scimGroup("idp-made", native)

	// Reads: the native member is not rendered, and the group reads exactly as it does
	// with no such member (#5363).
	withMember, listWithMember := e.get(gid), e.list()
	require.Equal(t, http.StatusOK, withMember.Code, withMember.Body.String())
	assert.NotContains(t, withMember.Body.String(), "local@corp.com")
	assert.NotContains(t, listWithMember.Body.String(), "local@corp.com")
	require.NoError(t, e.db.Where("user_id = ? AND group_id = ?", native, gid).Delete(&models.UserGroup{}).Error)
	sameAnswer(t, e.get(gid), withMember, "GET of a group with a native member")
	sameAnswer(t, e.list(), listWithMember, "LIST with a native member")
	e.addRow(gid, native)

	// PATCH remove: a no-op answered like removing an id that is not there (#5370).
	removeNative := e.patchMembers(gid, "remove", native)
	assert.True(t, e.isMember(gid, native), "a SCIM PATCH remove must not remove a native member")
	sameAnswer(t, e.patchMembers(gid, "remove", groupOwnMissingID), removeNative, "PATCH remove of a native member")

	// PUT that leaves the native member out keeps it.
	w := e.put(gid, "idp-made")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, e.isMember(gid, native), "a SCIM PUT must not drop a native member")

	// PUT or PATCH replace naming the native member: refused like a missing id.
	sameAnswer(t, e.put(gid, "idp-made", groupOwnMissingID), e.put(gid, "idp-made", native), "PUT naming a native member")
	sameAnswer(t, e.patchMembers(gid, "replace", groupOwnMissingID), e.patchMembers(gid, "replace", native), "PATCH replace naming a native member")
	// The add path refuses a native user, as before.
	sameAnswer(t, e.patchMembers(gid, "add", groupOwnMissingID), e.patchMembers(gid, "add", native), "PATCH add of a native user")
	assert.True(t, e.isMember(gid, native))
}

// Case 2: a SCIM user in a SCIM group. Everything works as before.
func TestSCIMGroupOwnershipHTTP_SCIMUserInSCIMGroup(t *testing.T) {
	e := newGroupOwnEnv(t)
	scim := e.scimUser("idp")
	w := e.do(http.MethodPost, "/scim/v2/Groups", "", `{"displayName":"idp-made","members":[{"value":"`+scim+`"}]}`, e.h.CreateGroup)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	gid := decodeSCIM(t, w)["id"].(string)
	assert.Contains(t, w.Body.String(), `"value":"`+scim+`"`)

	assert.Contains(t, e.get(gid).Body.String(), `"display":"idp@corp.com"`)
	assert.Contains(t, e.list().Body.String(), `"display":"idp@corp.com"`)

	w = e.patchMembers(gid, "remove", scim)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, e.isMember(gid, scim), "a SCIM PATCH remove removes a SCIM-managed member")

	w = e.put(gid, "idp-made", scim)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, e.isMember(gid, scim))
	w = e.put(gid, "idp-made")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, e.isMember(gid, scim), "a SCIM PUT drops a SCIM-managed member it leaves out")
}

// Case 3: a SCIM user next to a native user in a SCIM group. SCIM manages and sees
// only its own member.
func TestSCIMGroupOwnershipHTTP_SCIMUserNextToNativeUserInSCIMGroup(t *testing.T) {
	e := newGroupOwnEnv(t)
	native := e.nativeUser("local")
	scim := e.scimUser("idp")
	gid := e.scimGroup("idp-made", native)

	w := e.patchMembers(gid, "add", scim)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, e.isMember(gid, scim), "a SCIM user can be added to a SCIM group")

	got := e.get(gid).Body.String()
	assert.Contains(t, got, `"display":"idp@corp.com"`)
	assert.NotContains(t, got, "local@corp.com")
	assert.NotContains(t, got, `"value":"`+native+`"`)

	w = e.put(gid, "idp-made")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, e.isMember(gid, scim), "the SCIM member left out is dropped")
	assert.True(t, e.isMember(gid, native), "the native member stays")
	assert.NotContains(t, w.Body.String(), "local@corp.com", "the write response renders no native member either")
}

// Case 4: any user in a native group (#5370, #5363). The group itself is out of SCIM's
// reach: every read and write answers exactly like a group id that does not exist, the
// list does not show it, and nothing about the group or its members changes. Before
// groups.scim_managed, a SCIM user could be added to a native group and the group was
// listed, read, renamed and deleted like any other.
func TestSCIMGroupOwnershipHTTP_SCIMUserInNativeGroup(t *testing.T) {
	e := newGroupOwnEnv(t)
	native := e.nativeUser("local")
	scim := e.scimUser("idp")
	gid := e.nativeGroup("ui-made", native, scim)

	sameAnswer(t, e.get(groupOwnMissingID), e.get(gid), "GET of a native group")
	assert.NotContains(t, e.list().Body.String(), "ui-made", "LIST must not show a native group")
	sameAnswer(t, e.patchMembers(groupOwnMissingID, "add", scim), e.patchMembers(gid, "add", scim), "PATCH add to a native group")
	sameAnswer(t, e.patchMembers(groupOwnMissingID, "remove", scim), e.patchMembers(gid, "remove", scim), "PATCH remove from a native group")
	sameAnswer(t, e.put(groupOwnMissingID, "renamed"), e.put(gid, "renamed"), "PUT on a native group")
	sameAnswer(t, e.do(http.MethodDelete, "/scim/v2/Groups/"+groupOwnMissingID, groupOwnMissingID, "", e.h.DeleteGroup),
		e.do(http.MethodDelete, "/scim/v2/Groups/"+gid, gid, "", e.h.DeleteGroup), "DELETE of a native group")

	assert.True(t, e.isMember(gid, native), "the native member stays")
	assert.True(t, e.isMember(gid, scim), "the SCIM member of a native group is not SCIM's to remove")
	var g models.Group
	require.NoError(t, e.db.First(&g, gid).Error, "the native group still exists")
	assert.Equal(t, "ui-made", g.Name, "and keeps its name")
}
