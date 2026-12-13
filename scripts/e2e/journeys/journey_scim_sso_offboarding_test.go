//go:build e2e

package journeys

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/scripts/e2e/harness"
)

// scimSSOOffboardingConfig keeps the default SQLite storage and adds two SSO providers:
// okta opts in to SCIM offboarding, corp does not. Both issuers are unreachable, so
// discovery fails at boot: offboarding must not depend on the IdP signing anyone in.
const scimSSOOffboardingConfig = `storage:
  type: sqlite
  database:
    path: "keyorix.db"
  encryption:
    enabled: true
    dek_path: "keys/dek.key"
    salt_path: "keys/kek.salt"

sso:
  enabled: true
  providers:
    - name: okta
      type: oidc
      issuer: "http://127.0.0.1:9/okta"
      client_id: "kx-okta"
      scim_offboarding: true
    - name: corp
      type: oidc
      issuer: "http://127.0.0.1:9/corp"
      client_id: "kx-corp"
`

// TestJourney_SCIMSSOOffboarding (JIT-OFFB-SCIM-ADOPT-1) is the IdP offboarding an account
// bound to SSO (external_id sso:<provider>:<sub>) against a real server with
// sso.providers[].scim_offboarding on for okta and off for corp:
//
//  1. the IdP finds the okta account by userName, and does not see the corp one;
//  2. SCIM still cannot rename, re-email or reactivate the okta account;
//  3. SCIM active=false deactivates the okta account and its PAT stops working at once,
//     while the same request on the corp account is refused and its PAT keeps working;
//  4. SCIM DELETE deprovisions a second okta account and ends its PAT;
//  5. the audit rows name the provider and the key.
//
// The accounts are provisioned through SCIM and then rebound to sso: in the SQLite
// database, which is what an SSO sign-in's claim writes (external_id only); the PATs are
// seeded the same way as in TestJourney_SCIMProvisioning. Everything after that is the
// server's own behaviour.
func TestJourney_SCIMSSOOffboarding(t *testing.T) {
	serverBin, _ := harness.BuildBinaries(t)
	s := harness.StartServer(t, serverBin, harness.DBBackend{
		Name: "sqlite-scim-sso-offboarding", NoMFAReason: scimJourneyNoMFAReason, EnableSCIM: true,
		ConfigExtra: scimSSOOffboardingConfig,
	})
	t.Cleanup(s.Close)
	adminToken := adminLogin(t, s, "smoketestadmin", harness.BootstrapAdminPassword)
	dbPath := filepath.Join(s.Dir, "keyorix.db")

	scim := func(method, path string, body any, want int) scimJSON {
		t.Helper()
		env := restCall(t, s, s.SCIMToken, method, path, body)
		if env.StatusCode != want {
			t.Fatalf("SCIM %s %s: want HTTP %d, got %d: %s", method, path, want, env.StatusCode, env.Raw)
		}
		var out scimJSON
		if len(env.Raw) > 0 {
			if err := json.Unmarshal(env.Raw, &out); err != nil {
				t.Fatalf("SCIM %s %s: decode: %v\n%s", method, path, err, env.Raw)
			}
		}
		return out
	}
	// ssoAccount provisions a user, rebinds it to provider/sub as an SSO claim does, and
	// gives it a working PAT. It returns the id and the raw PAT.
	ssoAccount := func(email, provider string) (string, string) {
		t.Helper()
		u := scim(http.MethodPost, "/scim/v2/Users", map[string]any{
			"userName": email, "externalId": "idp|" + email, "displayName": "Leaver", "active": true,
			"emails": []map[string]any{{"value": email, "primary": true}},
		}, http.StatusCreated)
		if _, err := strconv.ParseUint(u.ID, 10, 32); err != nil {
			t.Fatalf("provisioned user id %q is not numeric", u.ID)
		}
		stmt := fmt.Sprintf("UPDATE users SET external_id = 'sso:%s:sub-%s' WHERE id = %s;", provider, u.ID, u.ID)
		if out, err := sqliteCLI(dbPath, stmt).CombinedOutput(); err != nil {
			t.Fatalf("bind user %s to sso provider %s: %v\n%s", u.ID, provider, err, out)
		}
		pat := "kx_pat_" + harness.NewSCIMToken(t)[:43]
		seedPAT(t, dbPath, u.ID, pat)
		restExpect(t, s, pat, http.MethodGet, "/api/v1/auth/profile", nil, http.StatusOK)
		return u.ID, pat
	}
	patStatus := func(pat string) int {
		t.Helper()
		return restCall(t, s, pat, http.MethodGet, "/api/v1/auth/profile", nil).StatusCode
	}
	filterCount := func(email string) int {
		t.Helper()
		return scim(http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`userName eq "`+email+`"`), nil, http.StatusOK).TotalResults
	}
	deactivate := scimPatch(map[string]any{"op": "replace", "path": "active", "value": false})

	const oktaEmail, corpEmail, gone = "okta-leaver@example.invalid", "corp-leaver@example.invalid", "okta-deleted@example.invalid"
	oktaID, oktaPAT := ssoAccount(oktaEmail, "okta")
	corpID, corpPAT := ssoAccount(corpEmail, "corp")
	goneID, gonePAT := ssoAccount(gone, "okta")

	// ── 1. visibility follows the key ───────────────────────────────────────────
	if n := filterCount(oktaEmail); n != 1 {
		t.Fatalf("okta (scim_offboarding on): filter userName eq must find the account, got totalResults=%d", n)
	}
	if n := filterCount(corpEmail); n != 0 {
		t.Fatalf("corp (scim_offboarding off): filter userName eq must not show the sso: account, got totalResults=%d", n)
	}
	scim(http.MethodGet, "/scim/v2/Users/"+corpID, nil, http.StatusNotFound)

	// ── 2. everything but deactivate/delete stays refused ───────────────────────
	oktaPath := "/scim/v2/Users/" + oktaID
	scim(http.MethodPatch, oktaPath, scimPatch(map[string]any{"op": "replace", "path": "displayName", "value": "Mallory"}), http.StatusNotFound)
	scim(http.MethodPut, oktaPath, map[string]any{
		"userName": "x@evil.invalid", "active": false, "emails": []map[string]any{{"value": "x@evil.invalid", "primary": true}},
	}, http.StatusNotFound)
	scim(http.MethodPatch, oktaPath, scimPatch(map[string]any{"op": "replace", "path": "active", "value": true}), http.StatusNotFound)
	if st := patStatus(oktaPAT); st != http.StatusOK {
		t.Fatalf("a refused SCIM request must change nothing: okta PAT want 200, got %d", st)
	}

	// ── 3. deactivate: okta ends the PAT, corp is refused and keeps it ──────────
	if off := scim(http.MethodPatch, oktaPath, deactivate, http.StatusOK); off.Active {
		t.Fatalf("PATCH active=false on the okta account: want active=false, got %+v", off)
	}
	if st := patStatus(oktaPAT); st != http.StatusUnauthorized {
		t.Fatalf("the okta account's PAT must stop working at once: want 401, got %d", st)
	}
	scim(http.MethodPatch, oktaPath, scimPatch(map[string]any{"op": "replace", "path": "active", "value": true}), http.StatusNotFound)
	scim(http.MethodPatch, "/scim/v2/Users/"+corpID, deactivate, http.StatusNotFound)
	if st := patStatus(corpPAT); st != http.StatusOK {
		t.Fatalf("corp (key off): the PAT keeps working, the documented gap: want 200, got %d", st)
	}

	// ── 4. delete ───────────────────────────────────────────────────────────────
	scim(http.MethodDelete, "/scim/v2/Users/"+goneID, nil, http.StatusNoContent)
	if st := patStatus(gonePAT); st != http.StatusUnauthorized {
		t.Fatalf("the deleted okta account's PAT: want 401, got %d", st)
	}

	// ── 5. audit rows name the provider and the key ─────────────────────────────
	for action, wantID := range map[string]string{"scim.user_updated": oktaID, "scim.user_deprovisioned": goneID} {
		env := restExpect(t, s, adminToken, http.MethodGet, "/api/v1/audit/search?limit=100&action="+url.QueryEscape(action), nil, http.StatusOK)
		var data struct {
			Events []struct {
				Description string `json:"description"`
			} `json:"events"`
		}
		if err := json.Unmarshal(env.Data, &data); err != nil {
			t.Fatalf("decode audit search for %s: %v\n%s", action, err, env.Raw)
		}
		found := false
		for _, e := range data.Events {
			if strings.Contains(e.Description, "user "+wantID+" ") && strings.Contains(e.Description, "sso provider okta") && strings.Contains(e.Description, "scim_offboarding") {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: no audit row for user %s naming sso provider okta and scim_offboarding: %s", action, wantID, env.Raw)
		}
	}
}
