//go:build e2e

package journeys

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/scripts/e2e/harness"
)

// The online two-administrator MFA reset (RECOVERY-MFA-RESET-1), docs/operator/lost-totp-runbook.md
// section 4b, driven against a real server on SQLite and on PostgreSQL:
//
//	POST /api/v1/mfa-reset-requests               admin A opens the request (own TOTP code)
//	GET  /api/v1/mfa-reset-requests?status=pending admin B sees it
//	POST /api/v1/mfa-reset-requests/{id}/approve  admin B approves (own TOTP code) and receives
//	                                              the user's one-time password, once
//
// Order of the journey:
//  1. two global administrators (A and B), a user who lost their authenticator (alice), a plain
//     user (bob), all with MFA (require_mfa is on); alice holds a live session;
//  2. refusals that change nothing: a non-admin requester (403), a request for oneself (400), for a
//     global administrator (422), a bad verified_by (400); alice's session still works afterwards;
//  3. A opens a request (201, pending); the same admin twice: a second request for alice while one
//     is pending (409) and A approving their own request (403, audited as DENIED); B lists it;
//  4. B approves (200): the one-time password is returned with an expiry near the default 72 h,
//     a second approval is refused (409), alice's old session is revoked (401) and her old
//     password no longer logs in;
//  5. alice signs in with the one-time password into a setup session (403 on everything else),
//     changes the password (which still owes the re-enrolment), enrols a new factor and the setup
//     session ends; the new password alone is not a login, and a code from her OLD authenticator
//     is refused while a recovery code of the new factor works;
//  6. the audit trail holds mfa.reset_requested, mfa.reset_approved (also the DENIED self-approval)
//     and mfa.reset, never the one-time password; offline verify-audit is VALID.
//
// Not covered here: cancelling a request and request expiry (handler/core tests), an SSO or machine
// target, the host-side `admin reset-mfa` (section 4a).

func TestJourney_MFAResetTwoAdmin_SQLite(t *testing.T) {
	serverBin, cliBin := harness.BuildBinaries(t)
	s := harness.StartServer(t, serverBin, harness.DBBackend{Name: "sqlite"})
	t.Cleanup(s.Close)
	runMFAResetTwoAdmin(t, serverBin, cliBin, s)
}

// pg-gated (KEYORIX_TEST_PG_DSN): skips without a Postgres DSN, like every other Postgres
// journey in this directory.
func TestJourney_MFAResetTwoAdmin_Postgres(t *testing.T) {
	base := os.Getenv("KEYORIX_TEST_PG_DSN")
	if base == "" {
		t.Skip("KEYORIX_TEST_PG_DSN not set -- skipping the Postgres leg of the two-admin MFA reset journey")
	}
	serverBin, cliBin := harness.BuildBinaries(t)
	dsn := isolatedPGDatabase(t, base, "j_mfa_reset")
	s := harness.StartServer(t, serverBin, j17PostgresBackend(t, dsn, t.TempDir()))
	t.Cleanup(s.Close)
	runMFAResetTwoAdmin(t, serverBin, cliBin, s)
}

func runMFAResetTwoAdmin(t *testing.T, serverBin, cliBin string, s *harness.Server) {
	t.Helper()
	const (
		adminA    = "smoketestadmin"
		adminB    = "mrsecondadmin"
		alice     = "mralice"
		bob       = "mrbob"
		adminBPw  = "Juniper-Basalt-27-Ferry!"
		alicePw   = "Willow-Granite-64-Plume!"
		aliceNew  = "Marble-Thistle-51-Canyon!"
		bobPw     = "Sorrel-Quartz-83-Lantern!"
		resetPath = "/api/v1/mfa-reset-requests"
		noCode    = "000000" // refusals are decided before the code is checked, so it is never spent
	)
	email := func(u string) string { return u + "@example.invalid" }

	// ── 1. people ────────────────────────────────────────────────────────────────
	requireMFAEnrolmentPremise(t, s, adminA, harness.BootstrapAdminPassword)
	tokenA, factorA := enrolTOTPFactor(t, s, adminA, harness.BootstrapAdminPassword)
	aEnv := adminEnv(s, tokenA)
	for _, u := range []struct{ name, pw string }{{adminB, adminBPw}, {alice, alicePw}, {bob, bobPw}} {
		runCLI(t, cliBin, withEnv(aEnv, "KEYORIX_INITIAL_PASSWORD="+u.pw), "user", "create",
			"--username", u.name, "--email", email(u.name))
	}
	runCLI(t, cliBin, aEnv, "rbac", "assign-role", "--user", email(adminB), "--role", "system_admin")
	tokenB, factorB := enrolTOTPFactor(t, s, adminB, adminBPw)
	tokenBob := mfaPersonaLogin(t, s, bob, bobPw)
	tokenAlice, factorAlice := enrolTOTPFactor(t, s, alice, alicePw)
	restExpect(t, s, tokenAlice, http.MethodGet, "/api/v1/auth/profile", nil, http.StatusOK)

	// nextCode returns a TOTP code for f from a step the server has not consumed yet.
	nextCode := func(f *mfaFactor) string {
		t.Helper()
		code, step := totpCodeAfterStepN(t, f.Secret, f.BurnedStep)
		f.BurnedStep = step
		return code
	}
	reqBody := func(user, verifiedBy, code string) map[string]string {
		return map[string]string{"user": user, "reason": "lost phone", "verified_by": verifiedBy,
			"evidence": "video call 10:05, ticket T-123", "code": code}
	}
	requireRefusal := func(env restEnvelope, want int, text string) {
		t.Helper()
		if env.StatusCode != want || !strings.Contains(string(env.Raw), text) {
			t.Fatalf("want HTTP %d naming %q, got %d: %s", want, text, env.StatusCode, env.Raw)
		}
	}

	// ── 2. refusals that change nothing ──────────────────────────────────────────
	// A plain user is stopped at the route's permission gate, before the reset rules run.
	requireRefusal(restCall(t, s, tokenBob, http.MethodPost, resetPath, reqBody(alice, "video", noCode)),
		http.StatusForbidden, "Insufficient permissions")
	requireRefusal(restCall(t, s, tokenA, http.MethodPost, resetPath, reqBody(adminA, "video", noCode)),
		http.StatusBadRequest, "your own account")
	requireRefusal(restCall(t, s, tokenA, http.MethodPost, resetPath, reqBody(adminB, "video", noCode)),
		http.StatusUnprocessableEntity, "global-admin role")
	requireRefusal(restCall(t, s, tokenA, http.MethodPost, resetPath, reqBody(alice, "telepathy", noCode)),
		http.StatusBadRequest, "verified_by")
	restExpect(t, s, tokenAlice, http.MethodGet, "/api/v1/auth/profile", nil, http.StatusOK)
	var pending struct {
		Requests []json.RawMessage `json:"requests"`
	}
	list := restExpect(t, s, tokenB, http.MethodGet, resetPath+"?status=pending", nil, http.StatusOK)
	if err := json.Unmarshal(list.Data, &pending); err != nil || len(pending.Requests) != 0 {
		t.Fatalf("after four refusals no request may be pending (err %v): %s", err, list.Data)
	}

	// ── 3. A requests; the same admin twice ──────────────────────────────────────
	created := restExpect(t, s, tokenA, http.MethodPost, resetPath, reqBody(alice, "video", nextCode(factorA)), http.StatusCreated)
	var cr struct {
		Request struct {
			ID              uint   `json:"id"`
			EffectiveStatus string `json:"effective_status"`
		} `json:"request"`
	}
	if err := json.Unmarshal(created.Data, &cr); err != nil || cr.Request.ID == 0 || cr.Request.EffectiveStatus != "pending" {
		t.Fatalf("request response: want a pending request with an id (err %v): %s", err, created.Data)
	}
	approvePath := fmt.Sprintf("%s/%d/approve", resetPath, cr.Request.ID)
	requireRefusal(restCall(t, s, tokenA, http.MethodPost, resetPath, reqBody(alice, "video", noCode)),
		http.StatusConflict, "already pending")
	requireRefusal(restCall(t, s, tokenA, http.MethodPost, approvePath, map[string]string{"code": noCode}),
		http.StatusForbidden, "cannot approve their own")
	restExpect(t, s, tokenAlice, http.MethodGet, "/api/v1/auth/profile", nil, http.StatusOK) // still nothing changed
	list = restExpect(t, s, tokenB, http.MethodGet, resetPath+"?status=pending", nil, http.StatusOK)
	if err := json.Unmarshal(list.Data, &pending); err != nil || len(pending.Requests) != 1 ||
		!strings.Contains(string(pending.Requests[0]), `"effective_status":"pending"`) {
		t.Fatalf("admin B must see exactly one pending request (err %v): %s", err, list.Data)
	}

	// ── 4. B approves: one-time password, once; the old credentials are dead ─────
	approved := restExpect(t, s, tokenB, http.MethodPost, approvePath, map[string]string{"code": nextCode(factorB)}, http.StatusOK)
	var ap struct {
		Username        string    `json:"username"`
		OneTimePassword string    `json:"one_time_password"`
		ExpiresAt       time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(approved.Data, &ap); err != nil || ap.OneTimePassword == "" || ap.Username != alice {
		t.Fatalf("approval must return %s's one-time password (err %v): %s", alice, err, approved.Raw)
	}
	if left := time.Until(ap.ExpiresAt); left < 60*time.Hour || left > 73*time.Hour {
		t.Fatalf("the one-time password should expire near the 72 h default, expires in %s", left)
	}
	requireRefusal(restCall(t, s, tokenB, http.MethodPost, approvePath, map[string]string{"code": noCode}),
		http.StatusConflict, "already approved or cancelled")
	if gone := restCall(t, s, tokenAlice, http.MethodGet, "/api/v1/auth/profile", nil); gone.StatusCode != http.StatusUnauthorized {
		t.Fatalf("alice's session from before the reset must be revoked: want 401, got %d: %s", gone.StatusCode, gone.Raw)
	}
	oldPw, _ := json.Marshal(map[string]string{"username": alice, "password": alicePw})
	if resp, err := journeyClient.Post(s.BaseURL+"/auth/login", "application/json", strings.NewReader(string(oldPw))); err != nil { // #nosec G107 -- fixed test harness URL
		t.Fatalf("POST /auth/login with the old password: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("the old password must be refused after the reset: want 401, got %d", resp.StatusCode)
		}
	}

	// ── 5. alice: one-time password -> setup session -> new password + new factor ─
	// passwordFirstSetup asserts the setup session is confined (403), that the password change
	// leaves only the enrolment owed, that enrolling ends the session and that the next login is
	// a two-step MFA login (here with a recovery code of the NEW factor).
	full := passwordFirstSetup(t, s, alice, ap.OneTimePassword, aliceNew)
	restExpect(t, s, full, http.MethodGet, "/api/v1/auth/profile", nil, http.StatusOK)
	// A code from the OLD authenticator must not open a session with the new password.
	login := restExpect(t, s, "", http.MethodPost, "/auth/login", map[string]string{"username": alice, "password": aliceNew}, http.StatusOK)
	var ch struct {
		MFAChallenge string `json:"mfa_challenge"`
	}
	if err := json.Unmarshal(login.Data, &ch); err != nil || ch.MFAChallenge == "" {
		t.Fatalf("the new password alone must lead to an MFA challenge (err %v): %s", err, login.Data)
	}
	stale := restCall(t, s, "", http.MethodPost, "/auth/mfa/verify",
		map[string]string{"mfa_challenge": ch.MFAChallenge, "code": nextCode(factorAlice)})
	if stale.StatusCode != http.StatusUnauthorized && stale.StatusCode != http.StatusBadRequest {
		t.Fatalf("a code from the pre-reset authenticator must be refused, got %d: %s", stale.StatusCode, stale.Raw)
	}

	// ── 6. audit and chain ───────────────────────────────────────────────────────
	byAction := func(action string) string {
		t.Helper()
		return string(restExpect(t, s, tokenA, http.MethodGet, "/api/v1/audit/search?limit=100&action="+action, nil, http.StatusOK).Raw)
	}
	if rows := byAction("mfa.reset_requested"); !strings.Contains(rows, "requested an MFA reset of user") {
		t.Fatalf("no successful mfa.reset_requested row: %s", rows)
	}
	if rows := byAction("mfa.reset_approved"); !strings.Contains(rows, "DENIED") {
		t.Fatalf("the refused self-approval must be audited as DENIED under mfa.reset_approved: %s", rows)
	}
	if rows := byAction("mfa.reset"); !strings.Contains(rows, alice) {
		t.Fatalf("no mfa.reset row for %s: %s", alice, rows)
	}
	all := string(restExpect(t, s, tokenA, http.MethodGet, "/api/v1/audit/search?limit=100", nil, http.StatusOK).Raw)
	if strings.Contains(all, ap.OneTimePassword) {
		t.Fatal("the one-time password appears in the audit trail")
	}
	s.Close()
	out, err := harness.RunAdminCmd(serverBin, s.Dir, s.Env, "verify-audit", "--config", s.ConfigPath)
	if err != nil || !strings.Contains(out, "Verdict: VALID") {
		t.Fatalf("verify-audit after the reset: err %v\n%s", err, out)
	}
}
