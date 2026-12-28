// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import (
	"encoding/json"
	"fmt"
	"maps"
)

func init() {
	// The MFA login's session insert and its mfa.login_verified row commit in one
	// audited transaction (mintAuditedSecondFactorSession, #4718). LogAuditEvent#1 of
	// this op is that row: an effect-then-error fault on it fails the transaction, so
	// the session rolls back with the row, and VerifyMFALoginPending takes its
	// post-verdict path on purpose (#5098, the comment after the mint): the wrong-code
	// 401, the attempt counted toward the lockout, the per-IP slot kept (LoginAttempt),
	// the TOTP step given back (MFASecret) and auth.login_error written. That is the
	// end state of the plain error at the same call and of CreateSession#1
	// (effect_then_error_exclusion_entry_post_auth_mfa_verify_createsession_test.go).
	//
	// The row is keyed on (op, method) like every row here. LogAuditEvent reaches the
	// error branch of this op only at call 1 (later calls run after the commit and the
	// op succeeds), and acceptState pins the end state for any call: no session added
	// or removed, at most the one charged slot, MFASecret changed only in
	// LastUsedStep, the auth.login_error row present and no new Success=true row.
	// Excluding the two tables alone would let a session left behind pass, because
	// the state would then match the reference.
	// Proving test: TestMFAVerifyRefusedLoginRow_EffectThenError_IsThePostVerdictDenial.
	registerEffectThenErrorExclusion("post_auth_mfa_verify_logauditevent", effectThenErrorExclusion{
		op: "REST POST /auth/mfa/verify", method: "LogAuditEvent", tables: []string{"LoginAttempt", "MFASecret"},
		acceptState: mfaVerifyPostVerdictDenialState,
	})
}

// mfaVerifyPostVerdictDenialState accepts the end state of an MFA login whose
// correct code was refused after the verdict: the Session table as before, the
// pre-fault login attempts plus at most the one charged slot, MFASecret rows that
// differ from the pre-fault ones only in LastUsedStep, exactly one new
// auth.login_error row and no new audit row that reports a success.
func mfaVerifyPostVerdictDenialState(before, after dbSnapshot) string {
	if added, gone := multisetMinus(after.Tables["Session"].Rows, before.Tables["Session"].Rows),
		multisetMinus(before.Tables["Session"].Rows, after.Tables["Session"].Rows); len(added)+len(gone) > 0 {
		return fmt.Sprintf("the Session table changed (%d added, %d gone) on a login answered as refused", len(added), len(gone))
	}
	if gone := multisetMinus(before.Tables["LoginAttempt"].Rows, after.Tables["LoginAttempt"].Rows); len(gone) > 0 {
		return fmt.Sprintf("%d login attempt(s) of the pre-fault state are gone", len(gone))
	}
	if n := len(multisetMinus(after.Tables["LoginAttempt"].Rows, before.Tables["LoginAttempt"].Rows)); n > 1 {
		return fmt.Sprintf("%d login attempts recorded, at most the one charged slot is expected", n)
	}
	if reason := onlyLastUsedStepChanged(before, after); reason != "" {
		return reason
	}
	audits, err := changedRows(before, after, "AuditEvent")
	if err != nil {
		return err.Error()
	}
	loginErrors := 0
	for _, row := range audits {
		if row["Success"] == true {
			return fmt.Sprintf("a new %v audit row reports a success on a login answered as refused", row["EventType"])
		}
		if row["EventType"] == "auth.login_error" {
			loginErrors++
		}
	}
	if loginErrors != 1 {
		return fmt.Sprintf("%d new auth.login_error rows, exactly one is expected", loginErrors)
	}
	return ""
}

// onlyLastUsedStepChanged reports a MFASecret row added, removed or changed in any
// column other than LastUsedStep.
func onlyLastUsedStepChanged(before, after dbSnapshot) string {
	decode := func(rows []string) (map[any]map[string]any, error) {
		out := make(map[any]map[string]any, len(rows))
		for _, r := range rows {
			var f map[string]any
			if err := json.Unmarshal([]byte(r), &f); err != nil {
				return nil, fmt.Errorf("MFASecret row %s: %w", r, err)
			}
			delete(f, "LastUsedStep")
			out[f["ID"]] = f
		}
		return out, nil
	}
	b, err := decode(before.Tables["MFASecret"].Rows)
	if err != nil {
		return err.Error()
	}
	a, err := decode(after.Tables["MFASecret"].Rows)
	if err != nil {
		return err.Error()
	}
	if !maps.EqualFunc(b, a, func(x, y map[string]any) bool { return fmt.Sprint(x) == fmt.Sprint(y) }) {
		return "MFASecret changed outside LastUsedStep (a row added, removed or edited)"
	}
	return ""
}
