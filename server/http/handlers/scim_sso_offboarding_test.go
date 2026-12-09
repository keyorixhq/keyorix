package handlers

// JIT-OFFB-SCIM-ADOPT-1: the SCIM wire path an IdP takes to offboard an sso: account
// (find by userName filter, GET by id, PATCH active=false or DELETE) with
// sso.providers[].scim_offboarding off and on. Effects are read back from storage.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// seedSSOAccountWithPAT stores an account bound to SSO provider okta (as JIT or an SSO
// claim leaves it) with one live PAT, and returns its SCIM id and stored id.
func seedSSOAccountWithPAT(t *testing.T, db *gorm.DB, email string) (string, uint) {
	t.Helper()
	u := &models.User{Username: email, UsernameFolded: email, Email: email, EmailFolded: email, DisplayName: "Leaver",
		IsActive: true, AccountState: "active", ExternalID: "sso:okta:sub-" + email}
	require.NoError(t, db.Create(u).Error)
	require.NoError(t, db.Create(&models.PersonalAccessToken{UserID: u.ID, Name: "ci", TokenHash: "hash-" + email, TokenPrefix: "kx_pat_x"}).Error)
	return strconv.FormatUint(uint64(u.ID), 10), u.ID
}

func scimFilterCount(t *testing.T, h *SCIMHandler, email string) float64 {
	t.Helper()
	w := httptest.NewRecorder()
	h.ListUsers(w, httptest.NewRequest(http.MethodGet, "/scim/v2/Users?filter=userName+eq+%22"+email+"%22", nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	n, _ := decodeSCIM(t, w)["totalResults"].(float64)
	return n
}

func scimGetCode(h *SCIMHandler, id string) int {
	w := httptest.NewRecorder()
	h.GetUser(w, withID(httptest.NewRequest(http.MethodGet, "/scim/v2/Users/"+id, nil), id))
	return w.Code
}

func scimPut(h *SCIMHandler, id, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ReplaceUser(w, withID(httptest.NewRequest(http.MethodPut, "/scim/v2/Users/"+id, bytes.NewReader([]byte(body))), id))
	return w
}

func TestSCIM_SSOOffboarding_KeyOff_Refused(t *testing.T) {
	h, db := setupSCIMTest(t)
	id, uid := seedSSOAccountWithPAT(t, db, "off@corp.com")

	require.Zero(t, scimFilterCount(t, h, "off@corp.com"), "key off: the filter does not show the sso: account")
	require.Equal(t, http.StatusNotFound, scimGetCode(h, id))
	require.Equal(t, http.StatusNotFound, patchSCIM(h, id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`).Code)
	w := httptest.NewRecorder()
	h.DeleteUser(w, withID(httptest.NewRequest(http.MethodDelete, "/scim/v2/Users/"+id, nil), id))
	require.Equal(t, http.StatusNotFound, w.Code)
	require.True(t, storedUser(t, db, uid).IsActive)
	require.EqualValues(t, 1, livePATCount(t, db, uid), "key off: the PAT survives")
}

func TestSCIM_SSOOffboarding_KeyOn_FindAndDeactivate(t *testing.T) {
	h, db := setupSCIMTest(t)
	h.coreService.SetSCIMOffboardingProviders([]string{"okta"})
	id, uid := seedSSOAccountWithPAT(t, db, "on@corp.com")

	require.EqualValues(t, 1, scimFilterCount(t, h, "on@corp.com"), "key on: the IdP finds the account")
	require.Equal(t, http.StatusOK, scimGetCode(h, id))

	// Still refused: a displayName PATCH, an externalId PATCH, a PUT that rewrites the email.
	for name, w := range map[string]*httptest.ResponseRecorder{
		"displayName":   patchSCIM(h, id, `{"Operations":[{"op":"replace","path":"displayName","value":"Mallory"}]}`),
		"externalId":    patchSCIM(h, id, `{"Operations":[{"op":"replace","path":"externalId","value":"okta|attacker"}]}`),
		"email rewrite": scimPut(h, id, `{"userName":"x@evil.test","emails":[{"value":"x@evil.test","primary":true}],"active":false}`),
		"reactivate":    patchSCIM(h, id, `{"Operations":[{"op":"replace","path":"active","value":true}]}`),
	} {
		require.Equal(t, http.StatusNotFound, w.Code, "%s: %s", name, w.Body.String())
	}
	u := storedUser(t, db, uid)
	require.True(t, u.IsActive)
	require.Equal(t, "on@corp.com", u.Email)
	require.Equal(t, "sso:okta:sub-on@corp.com", u.ExternalID)

	w := patchSCIM(h, id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	u = storedUser(t, db, uid)
	require.False(t, u.IsActive)
	require.Equal(t, "deprovisioned", u.AccountState)
	require.Zero(t, livePATCount(t, db, uid), "key on: the PAT is revoked")
}

func TestSCIM_SSOOffboarding_KeyOn_PUTAndDelete(t *testing.T) {
	h, db := setupSCIMTest(t)
	h.coreService.SetSCIMOffboardingProviders([]string{"okta"})
	id, uid := seedSSOAccountWithPAT(t, db, "put@corp.com")

	// Okta-style PUT of the whole resource with active=false.
	w := scimPut(h, id, `{"userName":"put@corp.com","displayName":"Someone Else","emails":[{"value":"PUT@corp.com","primary":true}],"active":false}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	u := storedUser(t, db, uid)
	require.False(t, u.IsActive)
	require.Equal(t, "Leaver", u.DisplayName, "no attribute is written")
	require.Zero(t, livePATCount(t, db, uid))

	id2, uid2 := seedSSOAccountWithPAT(t, db, "del@corp.com")
	w = httptest.NewRecorder()
	h.DeleteUser(w, withID(httptest.NewRequest(http.MethodDelete, "/scim/v2/Users/"+id2, nil), id2))
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	var gone models.User
	require.NoError(t, db.Unscoped().First(&gone, uid2).Error)
	require.True(t, gone.DeletedAt.Valid)
	require.Zero(t, livePATCount(t, db, uid2))
}
