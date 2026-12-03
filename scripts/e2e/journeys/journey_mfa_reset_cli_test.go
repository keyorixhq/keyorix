//go:build e2e

package journeys

import (
	"encoding/json"
	"errors"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/scripts/e2e/harness"
)

// The two-administrator MFA reset driven through the `keyorix mfa-reset` CLI
// (MFA-RESET-CLI-1, docs/operator/lost-totp-runbook.md section 4b), against a real server on
// SQLite. The API rules are covered by TestJourney_MFAResetTwoAdmin_*; this one proves the CLI
// side: the step-up code travels in KEYORIX_MFA_CODE (never a flag), the exit codes, the list
// and JSON output, and that the one-time password printed by `approve` really lets the user in.
//
//  1. admin A, admin B, alice (lost authenticator) and bob (plain user), all with MFA;
//  2. bob, a plain user, is refused (exit 4); a request for a user that does not exist is exit 5;
//  3. A requests a reset for alice; a second request while one is pending is exit 1 "already pending";
//  4. B lists the pending request as JSON, approves it, and gets the one-time password once;
//     approving again is exit 1; A approving their own request is exit 4;
//  5. alice signs in with the printed one-time password, sets a new password and enrols a new
//     factor (the setup flow of TestJourney_MFAResetTwoAdmin_*);
//  6. a second request (for bob) is cancelled by B: the pending list is empty again.
func TestJourney_MFAResetCLI_SQLite(t *testing.T) {
	serverBin, cliBin := harness.BuildBinaries(t)
	s := harness.StartServer(t, serverBin, harness.DBBackend{Name: "sqlite"})
	t.Cleanup(s.Close)

	const (
		adminA   = "smoketestadmin"
		adminB   = "mrcliadmin"
		alice    = "mrclialice"
		bob      = "mrclibob"
		adminBPw = "Juniper-Basalt-27-Ferry!"
		alicePw  = "Willow-Granite-64-Plume!"
		aliceNew = "Marble-Thistle-51-Canyon!"
		bobPw    = "Sorrel-Quartz-83-Lantern!"
		noCode   = "000000" // refusals are decided before the code is checked, so it is never spent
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
	_, _ = enrolTOTPFactor(t, s, alice, alicePw)

	nextCode := func(f *mfaFactor) string {
		t.Helper()
		code, step := totpCodeAfterStepN(t, f.Secret, f.BurnedStep)
		f.BurnedStep = step
		return code
	}
	otpLine := regexp.MustCompile(`(One-time password \(shown once, not stored\): )(\S+)`)
	// show logs one CLI call for the transcript; the one-time password and TOTP codes are masked.
	show := func(who string, code string, out string, args ...string) {
		t.Helper()
		masked := otpLine.ReplaceAllString(out, "${1}<masked>")
		if code != "" {
			masked = strings.ReplaceAll(masked, code, "<code>")
		}
		prefix := ""
		if args[1] == "request" || args[1] == "approve" {
			prefix = "KEYORIX_MFA_CODE=<code> "
		}
		t.Logf("\n$ [%s] %skeyorix %s\n%s", who, prefix, strings.Join(args, " "), strings.TrimRight(masked, "\n"))
	}
	// run runs `keyorix <args>` as the holder of token with a step-up code; it returns the
	// output and the process exit code.
	run := func(who, token, code string, args ...string) (string, int) {
		t.Helper()
		out, err := runCLIRaw(cliBin, withEnv(tokenEnv(s, token), "KEYORIX_MFA_CODE="+code), args...)
		exit := 0
		if err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("keyorix %s: %v", strings.Join(args, " "), err)
			}
			exit = ee.ExitCode()
		}
		show(who, code, out, args...)
		return out, exit
	}
	want := func(out string, exit, wantExit int, text string) {
		t.Helper()
		if exit != wantExit || !strings.Contains(out, text) {
			t.Fatalf("want exit %d naming %q, got exit %d:\n%s", wantExit, text, exit, out)
		}
	}
	requestArgs := func(user string) []string {
		return []string{"mfa-reset", "request", "--user", user, "--reason", "lost phone",
			"--verified-by", "video", "--evidence", "video call 10:05, ticket T-123"}
	}

	// ── 2. refusals ──────────────────────────────────────────────────────────────
	out, exit := run("bob", tokenBob, noCode, requestArgs(alice)...)
	want(out, exit, exitPermissionDenied, "Insufficient permissions")
	out, exit = run("A", tokenA, noCode, requestArgs("no-such-user")...)
	want(out, exit, exitNotFoundCode, "no such user")

	// ── 3. A requests; the duplicate is refused ──────────────────────────────────
	codeA := nextCode(factorA)
	out, exit = run("A", tokenA, codeA, requestArgs(alice)...)
	want(out, exit, 0, "A DIFFERENT global administrator must approve")
	out, exit = run("A", tokenA, noCode, requestArgs(alice)...)
	want(out, exit, 1, "already pending")

	// ── 4. B lists, approves, once ───────────────────────────────────────────────
	out, exit = run("B", tokenB, noCode, "mfa-reset", "list", "--status", "pending", "-o", "json")
	var pending []struct {
		ID              int    `json:"id"`
		EffectiveStatus string `json:"effective_status"`
	}
	if err := json.Unmarshal([]byte(out), &pending); err != nil || exit != 0 || len(pending) != 1 || pending[0].EffectiveStatus != "pending" {
		t.Fatalf("B must see exactly one pending request as JSON (exit %d, err %v):\n%s", exit, err, out)
	}
	id := strconv.Itoa(pending[0].ID)
	out, exit = run("A", tokenA, noCode, "mfa-reset", "approve", id)
	want(out, exit, exitPermissionDenied, "cannot approve their own")
	codeB := nextCode(factorB)
	out, exit = run("B", tokenB, codeB, "mfa-reset", "approve", id)
	want(out, exit, 0, "One-time password (shown once, not stored)")
	m := otpLine.FindStringSubmatch(out)
	if m == nil || strings.Count(out, m[2]) != 1 {
		t.Fatalf("the one-time password must be printed exactly once:\n%s", out)
	}
	otp := m[2]
	out, exit = run("B", tokenB, noCode, "mfa-reset", "approve", id)
	want(out, exit, 1, "already approved or cancelled")

	// ── 5. alice signs in with it and enrols a new device ────────────────────────
	full := passwordFirstSetup(t, s, alice, otp, aliceNew)
	restExpect(t, s, full, http.MethodGet, "/api/v1/auth/profile", nil, http.StatusOK)
	t.Logf("\n[alice] signed in with the one-time password, set a new password and enrolled a new authenticator; new session works (GET /api/v1/auth/profile 200)")

	// ── 6. cancel ────────────────────────────────────────────────────────────────
	out, exit = run("A", tokenA, nextCode(factorA), requestArgs(bob)...)
	want(out, exit, 0, "request ")
	out, exit = run("B", tokenB, noCode, "mfa-reset", "list", "--status", "pending", "-o", "json")
	if err := json.Unmarshal([]byte(out), &pending); err != nil || exit != 0 || len(pending) != 1 {
		t.Fatalf("B must see the request for bob (exit %d, err %v):\n%s", exit, err, out)
	}
	out, exit = run("B", tokenB, "", "mfa-reset", "cancel", strconv.Itoa(pending[0].ID))
	want(out, exit, 0, "Cancelled MFA reset request")
	out, exit = run("B", tokenB, noCode, "mfa-reset", "list", "--status", "pending")
	want(out, exit, 0, "No pending MFA reset requests.")
}

// The CLI's documented exit codes (cli/cmd/exitcodes.go).
const (
	exitPermissionDenied = 4
	exitNotFoundCode     = 5
)
