package faultops

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// postVerdictDenialState is the decided end state of a login refused by a
// storage fault AFTER its credential matched (#2880, #2894), written as an
// acceptState for the rows whose fault lands in or around the session
// transaction (mintAuditedLoginSessionFor, #4718): the transaction that
// inserts the session together with its auth.login row, and that row's audit
// write. The fault rolls the transaction back, so neither the session nor
// auth.login exists, and the caller denies through the post-verdict branch:
//
//   - Session: unchanged. No session is left behind (the token was never
//     delivered, so one that survived would be an undelivered live session).
//   - LoginAttempt: rows only added, at most one (the request's slot, kept as a
//     wrong credential keeps it). None removed.
//   - AuditEvent: rows only added, exactly one, an auth.login_error with
//     Success false. A success row (auth.login, webauthn.login_verified, any
//     Success true) is the trail claiming a login that did not happen.
//
// The table set of each row already refuses a diverged table it does not
// name; this checks the rows inside the tables it does name. MFASecret's
// consumed step on /auth/mfa/verify is the row's consumedColumns, not this.
func postVerdictDenialState(before, after dbSnapshot) string {
	if !slices.Equal(before.Tables["Session"].Rows, after.Tables["Session"].Rows) {
		return "Session changed: a refused login must leave no session"
	}
	for _, tbl := range []string{"LoginAttempt", "AuditEvent"} {
		if gone := multisetMinus(before.Tables[tbl].Rows, after.Tables[tbl].Rows); len(gone) > 0 {
			return fmt.Sprintf("%s lost %d row(s): a refused login only adds", tbl, len(gone))
		}
	}
	if n := addedRows(before, after, "LoginAttempt"); n > 1 {
		return fmt.Sprintf("LoginAttempt gained %d rows, want at most the request's one slot", n)
	}
	rows, err := changedRows(before, after, "AuditEvent")
	if err != nil {
		return err.Error()
	}
	if len(rows) != 1 {
		return fmt.Sprintf("AuditEvent gained %d rows, want exactly one auth.login_error", len(rows))
	}
	if typ, _ := rows[0]["EventType"].(string); typ != "auth.login_error" {
		return fmt.Sprintf("the added AuditEvent is %q, want auth.login_error", typ)
	}
	if ok, isBool := rows[0]["Success"].(bool); !isBool || ok {
		return fmt.Sprintf("the added auth.login_error has Success %v, want false", rows[0]["Success"])
	}
	return ""
}

// mfaVerifyStepReleasedDenialState is postVerdictDenialState for an ERROR in
// /auth/mfa/verify's session transaction: the consumed TOTP step is given back
// (VerifyMFALoginPending's releaseTOTPStepAfterRefusedLogin, #2567), so
// MFASecret differs from before only in LastUsedStep.
func mfaVerifyStepReleasedDenialState(before, after dbSnapshot) string {
	if reason := postVerdictDenialState(before, after); reason != "" {
		return reason
	}
	cols := []string{"LastUsedStep"}
	if rowsHashExcludingColumns(before.Tables["MFASecret"].Rows, cols) != rowsHashExcludingColumns(after.Tables["MFASecret"].Rows, cols) {
		return "MFASecret changed outside LastUsedStep"
	}
	return ""
}

const (
	sessionTxPostVerdictDesign = "internal/core/auth.go mintAuditedLoginSessionFor (#4718, AUDIT-FAILCLOSED-LOGIN-1): " +
		"the session and its success audit rows are written in ONE withAuditedMutation, so an error in that " +
		"transaction or in its audit write rolls the session back with them, and a panic is recovered and returned " +
		"as ErrLoginWritePanicked; the callers (auth.go Login, mfa.go VerifyMFALoginPending, webauthn.go " +
		"FinishWebAuthnLoginPending) deny it through the post-verdict branch (LoginCompletion.Failed, " +
		"ErrLoginPostVerdict), and server/http/handlers answers it like a wrong credential, keeps the slot and " +
		"audits auth.login_error"
	sessionTxPostVerdictWhy = "The credential matched before the session transaction failed, so the login is refused " +
		"and costs exactly what a wrong credential costs (#2880, #2894): the same response, the LoginAttempt slot " +
		"kept, the lockout counted, audited auth.login_error. Nothing of the login survives: the session and its " +
		"auth.login row roll back together. acceptState checks that per run: no session, and the one added " +
		"AuditEvent is the auth.login_error failure row, never a success row."
	mfaVerifyStepReleasedWhy = "MFASecret differs only in LastUsedStep: on an error (not a panic) the consumed step " +
		"is given back, CAS-guarded, so the user can retry the same code (#2567)."
	sessionTxPostVerdictDriveTest = "server/faultops/TestSessionTxPostVerdictRows_AcceptOnlyTheDecidedState"
	// Oracle (d) asks an effect-then-error run to end at the pre-fault or the
	// fault-free state; this one ends at neither, by design.
	sessionTxEffectThenErrorDesign = "effect-then-error: the audit row is written inside the session transaction, " +
		"so the error returned after it rolls it back with the session, and the run ends in the same denial as the error kind"
)

// TestSessionTxPostVerdictRows_AcceptOnlyTheDecidedState drives every
// oracleAByDesignErrors row whose acceptState is postVerdictDenialState or
// mfaVerifyStepReleasedDenialState through its own fault, then forges the
// worse end states the row must refuse: a session left behind, a success
// audit row in place of auth.login_error, a success row beside it. The
// forged success rows are also checked against the row WITHOUT its
// acceptState, which must accept them: that is what the field adds over the
// table set. The green case and the red-without-the-row case are
// TestOracleAByDesign_RowsAreLoadBearing's, which drives every row.
func TestSessionTxPostVerdictRows_AcceptOnlyTheDecidedState(t *testing.T) {
	denial := reflect.ValueOf(postVerdictDenialState).Pointer()
	released := reflect.ValueOf(mfaVerifyStepReleasedDenialState).Pointer()
	var population []oracleAByDesignError
	for _, e := range oracleAByDesignErrors {
		if e.acceptState == nil {
			continue
		}
		if p := reflect.ValueOf(e.acceptState).Pointer(); p == denial || p == released {
			population = append(population, e)
		}
	}
	// Calibration: WithTransaction#1 and LogAuditEvent#1 (error, panic) and
	// LogAuditEvent#1 (effect-then-error) on /auth/login, /auth/mfa/verify and
	// /auth/webauthn/login/finish. WithTransaction#1/effect-then-error commits
	// the login and answers success, so it needs no row. The WebAuthn finish
	// panic rows for CreateSession, GetUserRoles and GetUserPermissions carry the
	// state too (PASSKEY-REAUTH-UNDO-1, webauthn_login_panic_rows_pinned_test.go).
	if len(population) != 18 {
		t.Fatalf("%d rows use the post-verdict denial state, want 18", len(population))
	}
	for _, e := range population {
		t.Run(fmt.Sprintf("%s/%s#%d/%s", e.op, e.method, e.nth, e.kind), func(t *testing.T) {
			in, outcome, reason := driveFaultCase(t, e.op, e.method, e.nth, e.kind)
			if outcome != driveObserved {
				t.Fatalf("could not be driven (%s: %s)", outcome, reason)
			}
			matches := func(in oracleInput) bool {
				got := oracleAErrorByDesign(in, diffTables(in.before, in.after))
				return got != nil && got.op == e.op && got.method == e.method && got.kind == e.kind && got.nth == e.nth
			}
			if !matches(in) {
				t.Fatalf("premise: the real run must match the row: %q %v", in.result.Detail, diffTables(in.before, in.after))
			}
			added := multisetMinus(in.after.Tables["AuditEvent"].Rows, in.before.Tables["AuditEvent"].Rows)
			if len(added) != 1 || !strings.Contains(added[0], `"EventType":"auth.login_error"`) || !strings.Contains(added[0], `"Success":false`) {
				t.Fatalf("premise: the run adds one auth.login_error failure row, got %v", added)
			}
			forgeAudit := func(rows []string) oracleInput {
				out := in
				out.after = withTable(in.after, "AuditEvent", tableSnapshot{Table: "AuditEvent", Hash: "forged", Rows: rows})
				return out
			}
			kept := multisetMinus(in.after.Tables["AuditEvent"].Rows, added)
			success := strings.NewReplacer(`"EventType":"auth.login_error"`, `"EventType":"auth.login"`, `"Success":false`, `"Success":true`).Replace(added[0])
			loginError := strings.Replace(added[0], `"ID":`, `"ID":1`, 1)
			forged := map[string]oracleInput{
				"a session is left behind": func() oracleInput {
					out := in
					rows := append(append([]string{}, in.after.Tables["Session"].Rows...), `{"ID":999,"SessionToken":true,"UserID":1}`)
					out.after = withTable(in.after, "Session", tableSnapshot{Table: "Session", Hash: "forged", Rows: rows})
					return out
				}(),
				"auth.login success row instead of auth.login_error": forgeAudit(append(append([]string{}, kept...), success)),
				"auth.login success row beside auth.login_error":     forgeAudit(append(append([]string{}, in.after.Tables["AuditEvent"].Rows...), success)),
				"two auth.login_error rows":                          forgeAudit(append(append([]string{}, in.after.Tables["AuditEvent"].Rows...), loginError)),
			}
			for name, bad := range forged {
				if matches(bad) {
					t.Errorf("%s: the row accepted it", name)
				}
				if f := oracleFindingsWithout(t, bad, func() func() { return func() {} }); len(f) == 0 {
					t.Errorf("%s: the oracle reported nothing", name)
				}
			}
			// The forged audit rows are what acceptState adds: the table set
			// alone (AuditEvent allowed) accepts them.
			restore := withoutAcceptState(e)
			defer restore()
			if !matches(forged["auth.login success row instead of auth.login_error"]) {
				t.Error("calibration: without acceptState the row should accept a success row (the table set cannot see row content); the forgery tests nothing")
			}
		})
	}
}

// withoutAcceptState clears e's acceptState in oracleAByDesignErrors and
// returns the restore.
func withoutAcceptState(e oracleAByDesignError) func() {
	saved := oracleAByDesignErrors
	edited := slices.Clone(saved)
	for i := range edited {
		if edited[i].op == e.op && edited[i].method == e.method && edited[i].kind == e.kind && edited[i].nth == e.nth {
			edited[i].acceptState = nil
		}
	}
	oracleAByDesignErrors = edited
	return func() { oracleAByDesignErrors = saved }
}
