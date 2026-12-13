// scim_group_member_ownership_test.go — #5370 / #5363 over HTTP. SCIM group writes
// remove only the members SCIM manages, and group reads render only those members.
// It covers three cases: a native user in a native group, a SCIM user in a SCIM
// group, and a SCIM user in a native group. A native member must be indistinguishable
// from an id that is not there, for every answer the token sees.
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

// Case 1: a native user in a native group. SCIM neither sees nor changes the membership.
func TestSCIMGroupOwnershipHTTP_NativeUserInNativeGroup(t *testing.T) {
	e := newGroupOwnEnv(t)
	native := e.nativeUser("local")
	gid := e.nativeGroup("ui-made", native)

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
	w := e.put(gid, "ui-made")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, e.isMember(gid, native), "a SCIM PUT must not drop a native member")

	// PUT or PATCH replace naming the native member: refused like a missing id.
	sameAnswer(t, e.put(gid, "ui-made", groupOwnMissingID), e.put(gid, "ui-made", native), "PUT naming a native member")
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

// Case 3: a SCIM user in a native group, next to a native member. SCIM manages and
// sees only its own member. Adding a SCIM user to a native group is ALLOWED today:
// groups carry no ownership marker, so the add path cannot tell a native group from a
// SCIM one (#5370 item 2, pending a schema decision). This pins that behaviour so the
// change that adds the marker has to flip it on purpose.
func TestSCIMGroupOwnershipHTTP_SCIMUserInNativeGroup(t *testing.T) {
	e := newGroupOwnEnv(t)
	native := e.nativeUser("local")
	scim := e.scimUser("idp")
	gid := e.nativeGroup("ui-made", native)

	w := e.patchMembers(gid, "add", scim)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, e.isMember(gid, scim), "pinned: a SCIM user can be added to a native group until groups carry an ownership marker")

	got := e.get(gid).Body.String()
	assert.Contains(t, got, `"display":"idp@corp.com"`)
	assert.NotContains(t, got, "local@corp.com")
	assert.NotContains(t, got, `"value":"`+native+`"`)

	w = e.put(gid, "ui-made")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, e.isMember(gid, scim), "the SCIM member left out is dropped")
	assert.True(t, e.isMember(gid, native), "the native member stays")
	assert.NotContains(t, w.Body.String(), "local@corp.com", "the write response renders no native member either")
}
