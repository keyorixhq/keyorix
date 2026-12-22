package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/pkg/textsafety"
)

// KXSAN-5 item 2: what an OIDC id_token's email / name / sub claims become when the IdP
// sends control characters, bidirectional formatting characters, line breaks or very long
// text, on the auto-provision path (provisionSSOUser, sso.go).
//
// The IdP is an httptest server answering the token endpoint with a signed id_token; no
// network, no accounts. Storage is the mock the neighbouring SSO tests use. The hostile
// strings are built in code.
//
// Recorded behaviour (the assertions below pin it, so a later change is deliberate):
//   - username: derived to [a-z0-9] only, never carries a claim's unsafe character.
//   - email: a control or bidirectional character is refused (identity.NewFoldedName), so
//     no such email is stored; nothing is created.
//   - display name: NOT checked for control or bidirectional characters (only trimmed), so
//     it is stored as sent. The output encoders (CLI, HTML escaping) cover it; the plain
//     text email part and any other text sink do not. TestSSOClaims_DisplayNameStoredAsSent
//     flips when a boundary rule for it lands.
//   - audit text: the subject is written with %q, the name and email are not written, so no
//     claim can start a line in the audit description.

const ssoClaimTextNewID = uint(77)

type ssoClaimObs struct {
	err        error
	created    []models.User
	auditTexts []string
}

func ssoClaimRun(t *testing.T, claims map[string]any) ssoClaimObs {
	t.Helper()
	idp := &ssoFuzzIdP{}
	srv := httptest.NewServer(idp)
	t.Cleanup(srv.Close)

	sk := ssoFuzzKey(t)
	idp.set(200, "application/json", ssoFuzzJSON(ssoFuzzMint(t, func(c jwt.MapClaims) {
		for k, v := range claims {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
	}, jwt.SigningMethodES256, sk)))

	store := new(MockStorage)
	var obs ssoClaimObs
	p := &SSOProvider{
		Name: "okta", Issuer: ssoFuzzIssuer, ClientID: ssoFuzzClientID,
		HTTPClient: &http.Client{},
		OAuth: &oauth2.Config{
			ClientID: ssoFuzzClientID, ClientSecret: "s3cret",
			Endpoint:    oauth2.Endpoint{AuthURL: ssoFuzzIssuer + "/authorize", TokenURL: srv.URL},
			RedirectURL: "https://keyorix.test/auth/sso/okta/callback", Scopes: []string{"openid", "email"},
		},
		AutoProvision: true, TrustAssertedEmail: true,
	}
	c := &KeyorixCore{storage: store, now: func() time.Time { return ssoFuzzNow },
		ssoJWKS:      staticResolver{kid: "kid-1", key: &sk.PublicKey},
		ssoProviders: map[string]*SSOProvider{"okta": p}}

	row := &models.SSOLoginState{Provider: "okta", Nonce: ssoFuzzNonce, ReturnTo: "/dash",
		ExpiresAt: ssoFuzzNow.Add(300 * time.Second)}
	store.On("ConsumeSSOLoginState", mock.Anything, ssoFuzzState).Return(row, nil).Once()
	store.On("ConsumeSSOLoginState", mock.Anything, mock.Anything).Return((*models.SSOLoginState)(nil), errors.New("not found")).Maybe()
	store.On("GetUserByExternalID", mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound()).Maybe()
	store.On("GetUserByEmail", mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound()).Maybe()
	store.On("GetUserByUsername", mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound()).Maybe()
	store.On("GetUser", mock.Anything, ssoClaimTextNewID).Return(&models.User{ID: ssoClaimTextNewID, IsActive: true, AccountState: AccountActive}, nil).Maybe()
	store.On("CreateUser", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.created = append(obs.created, *a.Get(1).(*models.User))
	}).Return(&models.User{ID: ssoClaimTextNewID, IsActive: true, AccountState: AccountActive}, nil).Maybe()
	store.On("GetRoleByName", mock.Anything, mock.Anything).Return(&models.Role{ID: 3, Name: "system_viewer"}, nil).Maybe()
	store.On("GetRole", mock.Anything, mock.Anything).Return(&models.Role{ID: 3, Name: "system_viewer"}, nil).Maybe()
	store.On("AssignRole", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	store.On("GetUserGroups", mock.Anything, mock.Anything).Return([]*models.Group{}, nil).Maybe()
	store.On("ListUserLiveGroupMemberships", mock.Anything, mock.Anything).Return([]storage.UserGroupMembershipAt{}, nil).Maybe()
	store.On("GetUserRoles", mock.Anything, mock.Anything).Return([]*models.Role{}, nil).Maybe()
	store.On("GetRolePermissions", mock.Anything, mock.Anything).Return([]*models.Permission{}, nil).Maybe()
	store.On("RoleSetBypassesPermissionChecks", mock.Anything, mock.Anything).Return(false, nil).Maybe()
	store.On("CreateSession", mock.Anything, mock.Anything).Return(&models.Session{ID: 1, SessionToken: "tok"}, nil).Maybe()
	store.On("SetAccountStateIfMatches", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Maybe()
	store.On("UpdateLastLogin", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		if ev, ok := a.Get(1).(*models.AuditEvent); ok {
			obs.auditTexts = append(obs.auditTexts, ev.Description, ev.Diff)
		}
	}).Return(nil).Maybe()

	_, _, _, obs.err = c.CompleteSSO(context.Background(), "okta", "auth-code", ssoFuzzState, "ua", "203.0.113.9")
	return obs
}

func ssoClaimUnsafe(s string) bool {
	return strings.ContainsFunc(s, textsafety.IsUnsafeRune)
}

func ssoClaimForms() map[string]string {
	return map[string]string{
		"control-esc":   "a" + string(rune(0x1b)) + "[2Kb",
		"line-feed":     "a" + string(rune(0x0a)) + "Subject: x",
		"crlf":          "a" + string(rune(0x0d)) + string(rune(0x0a)) + "b",
		"bidi-override": "a" + string(rune(0x202e)) + "b",
		"bidi-isolate":  "a" + string(rune(0x2066)) + "b",
		"nul":           "a" + string(rune(0)) + "b",
	}
}

// TestSSOClaims_EmailWithUnsafeText_NothingStored: an email claim holding an unsafe
// character does not create an account, and the audit text stays clean.
func TestSSOClaims_EmailWithUnsafeText_NothingStored(t *testing.T) {
	for label, bad := range ssoClaimForms() {
		t.Run(label, func(t *testing.T) {
			obs := ssoClaimRun(t, map[string]any{"email": "ada" + bad + "@x.io", "name": "Ada"})
			require.Error(t, obs.err, "an email claim with an unsafe character was accepted")
			require.Empty(t, obs.created, "an account was created from an unsafe email claim")
			for _, s := range obs.auditTexts {
				require.False(t, ssoClaimUnsafe(s), "audit text carries an unsafe character: %q", s)
			}
		})
	}
}

// TestSSOClaims_UsernameIsCharsetBound: whatever the email local part holds, the derived
// username is [a-z0-9] only.
func TestSSOClaims_UsernameIsCharsetBound(t *testing.T) {
	for label, local := range map[string]string{
		"plain":      "ada",
		"dotted":     "ada.lovelace",
		"plus":       "ada+tag",
		"quoted":     "ada\"x",
		"non-ascii":  "ad" + string(rune(0xe9)) + "a",
		"very-long":  strings.Repeat("a", 400),
		"fullwidth":  string([]rune{0xff41, 0xff44, 0xff41}),
		"underscore": "ada_x",
	} {
		t.Run(label, func(t *testing.T) {
			obs := ssoClaimRun(t, map[string]any{"email": local + "@x.io", "name": "Ada"})
			if obs.err != nil || len(obs.created) == 0 {
				return // refused: nothing stored, nothing to check
			}
			for _, r := range obs.created[0].Username {
				require.True(t, r >= 'a' && r <= 'z' || r >= '0' && r <= '9', "username %q holds %q", obs.created[0].Username, r)
			}
			require.LessOrEqual(t, len(obs.created[0].Username), 64)
		})
	}
}

// TestSSOClaims_DisplayNameStoredAsSent pins today's behaviour: the display name from an
// IdP is trimmed and stored, with no control or bidirectional check. A boundary rule for it
// makes this test fail on purpose; replace the assertions with a refusal then.
func TestSSOClaims_DisplayNameStoredAsSent(t *testing.T) {
	for label, bad := range ssoClaimForms() {
		if label == "nul" {
			continue // a NUL is separately refused by the storage layer
		}
		t.Run(label, func(t *testing.T) {
			name := "Ada" + bad + "Lovelace"
			obs := ssoClaimRun(t, map[string]any{"email": "ada@x.io", "name": name})
			require.NoError(t, obs.err)
			require.Len(t, obs.created, 1)
			require.Equal(t, strings.TrimSpace(name), obs.created[0].DisplayName,
				"the display name is expected to be stored as sent today")
			require.False(t, ssoClaimUnsafe(obs.created[0].Username), "the username must stay clean")
			for _, s := range obs.auditTexts {
				require.False(t, ssoClaimUnsafe(s), "audit text carries an unsafe character: %q", s)
			}
		})
	}
}

// TestSSOClaims_SubjectInAuditText: a hostile subject claim reaches the audit description
// (sso.go:354, :913) and the description writer drops control characters
// (sanitizeAuditText), so no claim can start a line. A bidirectional formatting character is
// NOT dropped there today; it is pinned as stored so a change is deliberate.
func TestSSOClaims_SubjectInAuditText(t *testing.T) {
	for label, bad := range ssoClaimForms() {
		if label == "nul" {
			continue
		}
		t.Run(label, func(t *testing.T) {
			obs := ssoClaimRun(t, map[string]any{"sub": "u" + bad + "1", "email": "ada@x.io", "name": "Ada"})
			require.NoError(t, obs.err)
			require.NotEmpty(t, obs.auditTexts)
			bidi := strings.HasPrefix(label, "bidi")
			for _, s := range obs.auditTexts {
				require.False(t, strings.ContainsFunc(s, unicode.IsControl), "audit text carries a control character: %q", s)
				if bidi && strings.Contains(s, "subject=") {
					require.True(t, strings.ContainsFunc(s, textsafety.IsBidiFormatting),
						"bidi characters are expected to survive in the audit text today: %q", s)
				}
			}
		})
	}
}
