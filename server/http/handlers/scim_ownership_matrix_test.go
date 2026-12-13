package handlers

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestSCIM_OwnershipMatrix drives EVERY SCIM operation that takes or returns a user
// against every kind of account, and asserts exactly which kinds each operation may
// act on (INV-CORE-scim-ownership-excludes-sso-namespace, #3418). For a refused kind
// it asserts the response is the one a nonexistent id gets (a native id must stay
// indistinguishable from a missing one) and that the account row and its group
// memberships are untouched. TestSCIM_OwnershipMatrixCoversEveryHandler fails when a
// SCIM handler is added without a row here or an explicit exemption. It counts
// handlers, not operations. The group rows put the account in a natively created
// group: group member removal and member rendering act on SCIM-managed members only
// (#5370, #5363), whatever group they are in. Group rename (PUT/PATCH displayName),
// DeleteGroup and listing or reading native groups themselves are NOT ownership-gated
// (groups carry no ownership marker yet, #5370): DeleteGroup is an exemption, and all
// of them are in the invariant's "Not covered" note.
//
// Account kinds:
//   - native: a local account (no external id).
//   - ssoClaimedNative: a native account claimed by an SSO login through the
//     verified-email fallback. The claim is the storage write resolveSSOUser makes
//     (ClaimUserExternalIDIfUnset with "sso:<provider>:<sub>");
//     internal/core TestSCIMEntryPoints_SSOClaimedAccountIsNotSCIMManaged drives
//     the core entry points with that form.
//   - ssoClaimedOptedIn: ssoClaimedNative whose provider set
//     sso.providers[].scim_offboarding (JIT-OFFB-SCIM-ADOPT-1): SCIM may find it by
//     id or userName filter and deactivate or delete it (scimMayOffboard), nothing else.
//   - ssoClaimedOtherProvider: ssoClaimedNative while only ANOTHER provider opted in.
//   - scimCreated: created through POST /Users.
//   - scimCreatedSSOLinked: scimCreated, then the same SSO claim attempted; it must
//     not rewrite the SCIM externalId (resolveSSOUser never does for a non-empty id).
func TestSCIM_OwnershipMatrix(t *testing.T) {
	scimKinds := kindSet(kindSCIMCreated, kindSCIMCreatedSSOLinked)
	for _, op := range scimOwnershipOps() {
		for _, kind := range allAccountKinds {
			t.Run(op.name+"/"+string(kind), func(t *testing.T) {
				env := newOwnershipEnv(t)
				acct := env.makeAccount(kind)
				if op.prepare != nil {
					op.prepare(env, acct)
				}
				before := env.snapshot(acct.id)

				w := op.run(env, acct)
				allowed := op.allowed(scimKinds)[kind]
				if allowed {
					op.assertAllowed(t, env, acct, w)
					return
				}
				op.assertRefused(t, env, acct, w)
				assert.Equal(t, before, env.snapshot(acct.id),
					"%s on a %s account must not change the account or its memberships", op.name, kind)
			})
		}
	}
}

// scimOwnershipCoveredHandlers / scimOwnershipExempt classify every exported
// *SCIMHandler method. A handler that takes a user id, a user reference or a member
// list must be in the matrix; the exemptions say why each one is not.
var scimOwnershipExempt = map[string]string{
	"GetServiceProviderConfig": "static capability document; no account input or output",
	"DeleteGroup":              "deletes any group, native groups included, and its members lose the group's roles; only the last-admin guard (SCIM-5) applies; NOT ownership-gated: groups carry no ownership marker yet (#5370)",
}

func TestSCIM_OwnershipMatrixCoversEveryHandler(t *testing.T) {
	covered := map[string]bool{}
	for _, op := range scimOwnershipOps() {
		covered[op.handler] = true
	}
	typ := reflect.TypeFor[*SCIMHandler]()
	var missing []string
	for m := range typ.Methods() {
		name := m.Name
		if covered[name] {
			continue
		}
		if _, ok := scimOwnershipExempt[name]; ok {
			continue
		}
		missing = append(missing, name)
	}
	sort.Strings(missing)
	require.Empty(t, missing, "SCIM handler(s) with no ownership-matrix row and no exemption: add an op to scimOwnershipOps (or an exemption with its reason)")
	for name := range scimOwnershipExempt {
		_, ok := typ.MethodByName(name) // nosemgrep: go.lang.security.audit.unsafe-reflect-by-name.unsafe-reflect-by-name -- test-only lookup of the fixed scimOwnershipExempt keys on *SCIMHandler; no external input
		require.True(t, ok, "stale exemption %q: no such SCIMHandler method", name)
	}
}

type accountKind string

const (
	kindNative                  accountKind = "native"
	kindSSOClaimedNative        accountKind = "ssoClaimedNative"
	kindSSOClaimedOptedIn       accountKind = "ssoClaimedOptedIn"
	kindSSOClaimedOtherProvider accountKind = "ssoClaimedOtherProvider"
	kindSCIMCreated             accountKind = "scimCreated"
	kindSCIMCreatedSSOLinked    accountKind = "scimCreatedSSOLinked"
)

var allAccountKinds = []accountKind{kindNative, kindSSOClaimedNative, kindSSOClaimedOptedIn,
	kindSSOClaimedOtherProvider, kindSCIMCreated, kindSCIMCreatedSSOLinked}

func ssoClaimed(k accountKind) bool {
	return k == kindSSOClaimedNative || k == kindSSOClaimedOptedIn || k == kindSSOClaimedOtherProvider
}

func kindSet(ks ...accountKind) map[accountKind]bool {
	m := map[accountKind]bool{}
	for _, k := range ks {
		m[k] = true
	}
	return m
}

const ownershipMissingID = 4242

type ownershipEnv struct {
	t      *testing.T
	h      *SCIMHandler
	db     *gorm.DB
	ls     *store.LocalStorage
	groups int
	gid    string // the group prepare made, for the rows that need one
}

type ownershipAccount struct {
	id    uint
	email string
}

func newOwnershipEnv(t *testing.T) *ownershipEnv {
	t.Helper()
	h, db := setupSCIMTest(t)
	return &ownershipEnv{t: t, h: h, db: db, ls: store.NewLocalStorage(db)}
}

func (e *ownershipEnv) makeAccount(kind accountKind) ownershipAccount {
	e.t.Helper()
	const email = "acct@corp.com"
	ctx := context.Background()
	var id uint
	switch kind {
	case kindSSOClaimedOptedIn:
		e.h.coreService.SetSCIMOffboardingProviders([]string{"okta"})
	case kindSSOClaimedOtherProvider:
		e.h.coreService.SetSCIMOffboardingProviders([]string{"azure"})
	}
	switch {
	case kind == kindNative || ssoClaimed(kind):
		u := &models.User{Username: "acct", UsernameFolded: "acct", Email: email, EmailFolded: email,
			DisplayName: "Acct", IsActive: true, AccountState: "active"}
		require.NoError(e.t, e.db.Create(u).Error)
		id = u.ID
	default:
		w := e.do(http.MethodPost, "/scim/v2/Users", "",
			`{"userName":"`+email+`","externalId":"00u-acct","displayName":"Acct","active":true}`, e.h.CreateUser)
		require.Equal(e.t, http.StatusCreated, w.Code, w.Body.String())
		n, err := strconv.ParseUint(decodeSCIM(e.t, w)["id"].(string), 10, 32)
		require.NoError(e.t, err)
		id = uint(n)
		// Make it login-capable like a native account, so a refused deactivation
		// is observable on the same columns.
		require.NoError(e.t, e.db.Model(&models.User{}).Where("id = ?", id).Update("account_state", "active").Error)
	}
	if ssoClaimed(kind) || kind == kindSCIMCreatedSSOLinked {
		claimed, err := e.ls.ClaimUserExternalIDIfUnset(ctx, id, "sso:okta:sub-acct", time.Now())
		require.NoError(e.t, err)
		require.Equal(e.t, ssoClaimed(kind), claimed,
			"the SSO claim lands on an unfederated account and never on a SCIM-created one")
	}
	return ownershipAccount{id: id, email: email}
}

type ownershipSnapshot struct {
	Email, DisplayName, AccountState, ExternalID string
	IsActive, Deleted                            bool
	Groups                                       int64
}

func (e *ownershipEnv) snapshot(id uint) ownershipSnapshot {
	e.t.Helper()
	var u models.User
	require.NoError(e.t, e.db.Unscoped().First(&u, id).Error)
	var groups int64
	require.NoError(e.t, e.db.Model(&models.UserGroup{}).Where("user_id = ?", id).Count(&groups).Error)
	return ownershipSnapshot{Email: u.Email, DisplayName: u.DisplayName, AccountState: u.AccountState,
		ExternalID: u.ExternalID, IsActive: u.IsActive, Deleted: u.DeletedAt.Valid, Groups: groups}
}

func (e *ownershipEnv) do(method, target, id, body string, fn http.HandlerFunc) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader([]byte(body)))
	if id != "" {
		req = withID(req, id)
	}
	w := httptest.NewRecorder()
	fn(w, req)
	return w
}

// makeGroup creates an empty SCIM group and returns its id.
func (e *ownershipEnv) makeGroup() string {
	e.t.Helper()
	e.groups++
	w := e.do(http.MethodPost, "/scim/v2/Groups", "", fmt.Sprintf(`{"displayName":"grp%d"}`, e.groups), e.h.CreateGroup)
	require.Equal(e.t, http.StatusCreated, w.Code, w.Body.String())
	return decodeSCIM(e.t, w)["id"].(string)
}

type scimOwnershipOp struct {
	name    string
	handler string // the *SCIMHandler method this row covers
	// prepare (optional) sets up state before the snapshot the refused check compares.
	prepare func(e *ownershipEnv, a ownershipAccount)
	run     func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder
	// missing runs the same operation against a nonexistent account; a refused
	// kind must get exactly this response.
	missing       func(e *ownershipEnv) *httptest.ResponseRecorder
	allowed       func(scimKinds map[accountKind]bool) map[accountKind]bool
	assertAllowed func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder)
	// refusedCheck overrides the default "same response as a missing id" check.
	refusedCheck func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder)
}

func (op scimOwnershipOp) assertRefused(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
	t.Helper()
	if op.refusedCheck != nil {
		op.refusedCheck(t, e, a, w)
		return
	}
	ref := op.missing(e)
	assert.Equal(t, ref.Code, w.Code, "a refused account must answer like a missing one (status); body=%s", w.Body.String())
	assert.Equal(t, ref.Body.String(), w.Body.String(), "a refused account must answer like a missing one (body)")
}

func onlySCIM(scimKinds map[accountKind]bool) map[accountKind]bool { return scimKinds }
func nobody(map[accountKind]bool) map[accountKind]bool             { return map[accountKind]bool{} }

// scimOrOptedIn is the scimMayOffboard / SCIMVisible set: SCIM-owned accounts plus the
// sso: accounts of a provider with scim_offboarding on (find, deactivate, delete only).
func scimOrOptedIn(scimKinds map[accountKind]bool) map[accountKind]bool {
	m := map[accountKind]bool{kindSSOClaimedOptedIn: true}
	for k := range scimKinds {
		m[k] = true
	}
	return m
}

func idStr(id uint) string { return strconv.FormatUint(uint64(id), 10) }

func groupMemberBody(name string, id string) string {
	return `{"displayName":"` + name + `","members":[{"value":"` + id + `"}]}`
}

func scimOwnershipOps() []scimOwnershipOp {
	userPath := func(id string) string { return "/scim/v2/Users/" + id }
	putBody := `{"userName":"x","displayName":"Rewritten","emails":[{"value":"attacker@corp.com","primary":true}],"active":true}`
	patchOff := `{"Operations":[{"op":"replace","path":"active","value":false}]}`
	filterTarget := func(email string) string {
		return "/scim/v2/Users?filter=" + url.QueryEscape(`userName eq "`+email+`"`)
	}
	groupStatus := func(want int) func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
		return func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
			assert.Equal(t, want, w.Code, w.Body.String())
			assert.Equal(t, int64(1), e.snapshot(a.id).Groups, "a SCIM-managed member must be added")
		}
	}
	// A refused member answers with the class-based SCIM error, which names no id, so
	// the body must equal a nonexistent member's byte for byte.
	groupRefused := func(run func(e *ownershipEnv, id string) *httptest.ResponseRecorder) func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
		return func(t *testing.T, e *ownershipEnv, _ ownershipAccount, w *httptest.ResponseRecorder) {
			ref := run(e, idStr(ownershipMissingID))
			assert.Equal(t, ref.Code, w.Code, "a refused member must answer like a missing one (status); body=%s", w.Body.String())
			assert.Equal(t, ref.Body.String(), w.Body.String(), "a refused member must answer like a missing one (body)")
		}
	}
	groupCreate := func(e *ownershipEnv, id string) *httptest.ResponseRecorder {
		return e.do(http.MethodPost, "/scim/v2/Groups", "", groupMemberBody("eng-"+id, id), e.h.CreateGroup)
	}
	groupReplace := func(e *ownershipEnv, id string) *httptest.ResponseRecorder {
		gid := e.makeGroup()
		return e.do(http.MethodPut, "/scim/v2/Groups/"+gid, gid, groupMemberBody("grp-replaced-"+id, id), e.h.ReplaceGroup)
	}
	groupPatchAdd := func(e *ownershipEnv, id string) *httptest.ResponseRecorder {
		gid := e.makeGroup()
		body := `{"Operations":[{"op":"add","path":"members","value":[{"value":"` + id + `"}]}]}`
		return e.do(http.MethodPatch, "/scim/v2/Groups/"+gid, gid, body, e.h.PatchGroup)
	}
	// memberOfNativeGroup puts the account in a natively created group (no SCIM
	// involvement) and returns the group id, for the removal rows.
	memberOfNativeGroup := func(e *ownershipEnv, a ownershipAccount) string {
		e.t.Helper()
		e.groups++
		name := fmt.Sprintf("native-grp%d", e.groups)
		g := &models.Group{Name: name, NameFolded: name}
		require.NoError(e.t, e.db.Create(g).Error)
		require.NoError(e.t, e.db.Create(&models.UserGroup{UserID: a.id, GroupID: g.ID}).Error)
		require.Equal(e.t, int64(1), e.snapshot(a.id).Groups)
		return idStr(g.ID)
	}
	inNativeGroup := func(e *ownershipEnv, a ownershipAccount) { e.gid = memberOfNativeGroup(e, a) }
	groupMemberRemoved := func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, int64(0), e.snapshot(a.id).Groups, "a SCIM-managed member is removed")
	}
	// A PATCH remove of an account SCIM does not own is a no-op answered byte for byte
	// like the removal of a missing id from the same group; the matrix checks the
	// membership stays (snapshot) (#5370).
	groupRemoveLikeMissing := func(t *testing.T, e *ownershipEnv, _ ownershipAccount, w *httptest.ResponseRecorder) {
		body := `{"Operations":[{"op":"remove","path":"members[value eq \"` + idStr(ownershipMissingID) + `\"]"}]}`
		ref := e.do(http.MethodPatch, "/scim/v2/Groups/"+e.gid, e.gid, body, e.h.PatchGroup)
		assert.Equal(t, ref.Code, w.Code, "status must match the missing-id removal; body=%s", w.Body.String())
		assert.Equal(t, ref.Body.String(), w.Body.String(), "body must match the missing-id removal")
	}
	// A PUT that leaves out an account SCIM does not own keeps it and does not render it.
	groupDropIgnored := func(t *testing.T, _ *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.NotContains(t, w.Body.String(), `"value":"`+idStr(a.id)+`"`)
		assert.NotContains(t, w.Body.String(), a.email)
	}
	groupMemberKeptAndRendered := func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, int64(1), e.snapshot(a.id).Groups, "a SCIM-managed member named in the member set is kept")
		assert.Contains(t, w.Body.String(), `"display":"`+a.email+`"`, "the response renders the kept SCIM-managed member")
	}
	// groupRendersMember / groupHidesMember check a group read (#5363): a SCIM-managed
	// member is rendered with its id and email; any other member is left out entirely.
	groupRendersMember := func(t *testing.T, _ *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), `"value":"`+idStr(a.id)+`"`)
		assert.Contains(t, w.Body.String(), `"display":"`+a.email+`"`)
	}
	groupHidesMember := func(t *testing.T, _ *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.NotContains(t, w.Body.String(), `"value":"`+idStr(a.id)+`"`, "a member SCIM does not own must not be rendered (#5363)")
		assert.NotContains(t, w.Body.String(), a.email, "a member SCIM does not own must not leak its email (#5363)")
	}
	groupPatchReplace := func(e *ownershipEnv, id string) *httptest.ResponseRecorder {
		gid := e.makeGroup()
		body := `{"Operations":[{"op":"replace","path":"members","value":[{"value":"` + id + `"}]}]}`
		return e.do(http.MethodPatch, "/scim/v2/Groups/"+gid, gid, body, e.h.PatchGroup)
	}
	// keepMemberBody names the account as the only member and keeps the group's name,
	// so the row pins the member set alone and not a rename.
	keepMemberBody := func(e *ownershipEnv, gid string, a ownershipAccount) string {
		e.t.Helper()
		var g models.Group
		require.NoError(e.t, e.db.First(&g, gid).Error)
		return groupMemberBody(g.Name, idStr(a.id))
	}

	return []scimOwnershipOp{
		{
			name: "get", handler: "GetUser", allowed: scimOrOptedIn,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodGet, userPath(idStr(a.id)), idStr(a.id), "", e.h.GetUser)
			},
			missing: func(e *ownershipEnv) *httptest.ResponseRecorder {
				return e.do(http.MethodGet, userPath(idStr(ownershipMissingID)), idStr(ownershipMissingID), "", e.h.GetUser)
			},
			assertAllowed: func(t *testing.T, _ *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, idStr(a.id), decodeSCIM(t, w)["id"])
			},
		},
		{
			name: "listFilter", handler: "ListUsers", allowed: scimOrOptedIn,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodGet, filterTarget(a.email), "", "", e.h.ListUsers)
			},
			missing: func(e *ownershipEnv) *httptest.ResponseRecorder {
				return e.do(http.MethodGet, filterTarget("nobody@corp.com"), "", "", e.h.ListUsers)
			},
			assertAllowed: func(t *testing.T, _ *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				res := decodeSCIM(t, w)["Resources"].([]any)
				require.Len(t, res, 1)
				assert.Equal(t, idStr(a.id), res[0].(map[string]any)["id"])
			},
		},
		{
			name: "listPage", handler: "ListUsers", allowed: onlySCIM,
			run: func(e *ownershipEnv, _ ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodGet, "/scim/v2/Users", "", "", e.h.ListUsers)
			},
			assertAllowed: func(t *testing.T, _ *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				body := decodeSCIM(t, w)
				assert.EqualValues(t, 1, body["totalResults"])
				res := body["Resources"].([]any)
				require.Len(t, res, 1)
				assert.Equal(t, idStr(a.id), res[0].(map[string]any)["id"])
			},
			refusedCheck: func(t *testing.T, _ *ownershipEnv, _ ownershipAccount, w *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				body := decodeSCIM(t, w)
				assert.EqualValues(t, 0, body["totalResults"], "the list must not count a non-SCIM account")
				assert.Empty(t, body["Resources"])
			},
		},
		{
			// A create whose userName/email is already taken never adopts or touches
			// the existing account, whatever its kind.
			name: "createCollision", handler: "CreateUser", allowed: nobody,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodPost, "/scim/v2/Users", "",
					`{"userName":"`+a.email+`","externalId":"00u-other","active":false}`, e.h.CreateUser)
			},
			refusedCheck: func(t *testing.T, e *ownershipEnv, _ ownershipAccount, w *httptest.ResponseRecorder) {
				assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
				var n int64
				require.NoError(t, e.db.Model(&models.User{}).Count(&n).Error)
				assert.Equal(t, int64(1), n, "no second account may be created")
			},
		},
		{
			name: "replace", handler: "ReplaceUser", allowed: onlySCIM,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodPut, userPath(idStr(a.id)), idStr(a.id), putBody, e.h.ReplaceUser)
			},
			missing: func(e *ownershipEnv) *httptest.ResponseRecorder {
				return e.do(http.MethodPut, userPath(idStr(ownershipMissingID)), idStr(ownershipMissingID), putBody, e.h.ReplaceUser)
			},
			assertAllowed: func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, "attacker@corp.com", e.snapshot(a.id).Email)
			},
		},
		{
			name: "patchDeactivate", handler: "PatchUser", allowed: scimOrOptedIn,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodPatch, userPath(idStr(a.id)), idStr(a.id), patchOff, e.h.PatchUser)
			},
			missing: func(e *ownershipEnv) *httptest.ResponseRecorder {
				return e.do(http.MethodPatch, userPath(idStr(ownershipMissingID)), idStr(ownershipMissingID), patchOff, e.h.PatchUser)
			},
			assertAllowed: func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.False(t, e.snapshot(a.id).IsActive)
			},
		},
		{
			name: "deprovision", handler: "DeleteUser", allowed: scimOrOptedIn,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodDelete, userPath(idStr(a.id)), idStr(a.id), "", e.h.DeleteUser)
			},
			missing: func(e *ownershipEnv) *httptest.ResponseRecorder {
				return e.do(http.MethodDelete, userPath(idStr(ownershipMissingID)), idStr(ownershipMissingID), "", e.h.DeleteUser)
			},
			assertAllowed: func(t *testing.T, e *ownershipEnv, a ownershipAccount, w *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
				assert.True(t, e.snapshot(a.id).Deleted)
			},
		},
		{
			name: "groupCreateMember", handler: "CreateGroup", allowed: onlySCIM,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return groupCreate(e, idStr(a.id))
			},
			assertAllowed: groupStatus(http.StatusCreated),
			refusedCheck:  groupRefused(groupCreate),
		},
		{
			name: "groupReplaceMember", handler: "ReplaceGroup", allowed: onlySCIM,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return groupReplace(e, idStr(a.id))
			},
			assertAllowed: groupStatus(http.StatusOK),
			refusedCheck:  groupRefused(groupReplace),
		},
		{
			name: "groupPatchAddMember", handler: "PatchGroup", allowed: onlySCIM,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				return groupPatchAdd(e, idStr(a.id))
			},
			assertAllowed: groupStatus(http.StatusOK),
			refusedCheck:  groupRefused(groupPatchAdd),
		},
		{
			// #5370: a PATCH remove acts only on SCIM-managed members; the last-admin
			// guard (SCIM-5) still runs for them.
			name: "groupPatchRemoveMember", handler: "PatchGroup", allowed: onlySCIM,
			prepare: inNativeGroup,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				gid := e.gid
				body := `{"Operations":[{"op":"remove","path":"members[value eq \"` + idStr(a.id) + `\"]"}]}`
				return e.do(http.MethodPatch, "/scim/v2/Groups/"+gid, gid, body, e.h.PatchGroup)
			},
			assertAllowed: groupMemberRemoved,
			refusedCheck:  groupRemoveLikeMissing,
		},
		{
			// #5370: a PUT member set that leaves an account out drops it only when SCIM
			// manages it.
			name: "groupReplaceDropsMember", handler: "ReplaceGroup", allowed: onlySCIM,
			prepare: inNativeGroup,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				gid := e.gid
				return e.do(http.MethodPut, "/scim/v2/Groups/"+gid, gid, `{"displayName":"grp-emptied","members":[]}`, e.h.ReplaceGroup)
			},
			assertAllowed: groupMemberRemoved,
			refusedCheck:  groupDropIgnored,
		},
		{
			// #5370/#5363: a PUT member set that names an existing member SCIM does not
			// own is refused like naming a missing id (it would otherwise tell the
			// token which ids are native members).
			name: "groupReplaceKeepsMemberRendersIt", handler: "ReplaceGroup", allowed: onlySCIM,
			prepare: inNativeGroup,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				gid := e.gid
				return e.do(http.MethodPut, "/scim/v2/Groups/"+gid, gid, keepMemberBody(e, gid, a), e.h.ReplaceGroup)
			},
			assertAllowed: groupMemberKeptAndRendered,
			refusedCheck:  groupRefused(groupReplace),
		},
		{
			// A PATCH replace of members goes through ReplaceSCIMGroup like a PUT.
			name: "groupPatchReplaceKeepsMemberRendersIt", handler: "PatchGroup", allowed: onlySCIM,
			prepare: inNativeGroup,
			run: func(e *ownershipEnv, a ownershipAccount) *httptest.ResponseRecorder {
				gid := e.gid
				body := `{"Operations":[{"op":"replace","path":"members","value":[{"value":"` + idStr(a.id) + `"}]}]}`
				return e.do(http.MethodPatch, "/scim/v2/Groups/"+gid, gid, body, e.h.PatchGroup)
			},
			assertAllowed: groupMemberKeptAndRendered,
			refusedCheck:  groupRefused(groupPatchReplace),
		},
		{
			// #5363: a group read renders only the SCIM-managed members.
			name: "groupGetRendersMember", handler: "GetGroup", allowed: onlySCIM,
			prepare: inNativeGroup,
			run: func(e *ownershipEnv, _ ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodGet, "/scim/v2/Groups/"+e.gid, e.gid, "", e.h.GetGroup)
			},
			assertAllowed: groupRendersMember,
			refusedCheck:  groupHidesMember,
		},
		{
			name: "groupListRendersMember", handler: "ListGroups", allowed: onlySCIM,
			prepare: inNativeGroup,
			run: func(e *ownershipEnv, _ ownershipAccount) *httptest.ResponseRecorder {
				return e.do(http.MethodGet, "/scim/v2/Groups", "", "", e.h.ListGroups)
			},
			assertAllowed: groupRendersMember,
			refusedCheck:  groupHidesMember,
		},
	}
}
