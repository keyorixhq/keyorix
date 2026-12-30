package faultops

import (
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// withoutEffectThenErrorAcceptState clears acceptState on the exclusion row for
// (op, method) and returns the restore.
func withoutEffectThenErrorAcceptState(op, method string) func() {
	saved := effectThenErrorExtraExclusions
	edited := slices.Clone(saved)
	for i := range edited {
		if edited[i].op == op && edited[i].method == method {
			edited[i].acceptState = nil
		}
	}
	effectThenErrorExtraExclusions = edited
	return func() { effectThenErrorExtraExclusions = saved }
}

// TestMFAVerifyCreateSessionEffectThenError_AcceptStateRefusesWorseEndStates
// proves the acceptState of effect_then_error_exclusion_entry_post_auth_mfa_verify_createsession:
// LoginAttempt and MFASecret are excluded from oracle (d) for this fault, so
// without acceptState the row would take any content of those two tables. With
// it the row accepts only the decided denial (no session, one auth.login_error
// failure row, MFASecret differing only in LastUsedStep) and refuses the worse
// end states below, each planted into the real run's end state.
func TestMFAVerifyCreateSessionEffectThenError_AcceptStateRefusesWorseEndStates(t *testing.T) {
	in, outcome, reason := driveFaultCase(t, mfaVerifyOp, "CreateSession", 1, faultstorage.KindEffectThenError)
	if outcome != driveObserved {
		t.Fatalf("CreateSession#1/effect-then-error was not observed (%s: %s)", outcome, reason)
	}
	noop := func() func() { return func() {} }
	dropAcceptState := func() func() { return withoutEffectThenErrorAcceptState(mfaVerifyOp, "CreateSession") }

	t.Run("green: the real end state is accepted", func(t *testing.T) {
		if r := mfaVerifyStepReleasedDenialState(in.before, in.after); r != "" {
			t.Fatalf("acceptState rejects the real end state: %s", r)
		}
		if f := oracleFindingsWithout(t, in, noop); len(f) > 0 {
			t.Fatalf("oracle findings on the real end state: %v", f)
		}
	})

	t.Run("red: a session left behind", func(t *testing.T) {
		bad := in
		bad.after = withTable(in.after, "Session", in.refAfter.Tables["Session"])
		if len(bad.after.Tables["Session"].Rows) <= len(in.before.Tables["Session"].Rows) {
			t.Fatal("the reference run minted no session to leave behind")
		}
		if r := mfaVerifyStepReleasedDenialState(bad.before, bad.after); r == "" {
			t.Error("acceptState accepts a left-behind session")
		}
		if f := oracleDFindings(oracleFindingsWithout(t, bad, noop)); len(f) == 0 {
			t.Fatal("oracle (d) accepts an effect-then-error that left a live session")
		}
	})

	t.Run("red: a success audit row beside auth.login_error", func(t *testing.T) {
		var success []string
		for _, row := range in.refAfter.Tables["AuditEvent"].Rows {
			if strings.Contains(row, `"mfa.login_verified"`) {
				success = append(success, row)
			}
		}
		if len(success) != 1 {
			t.Fatalf("want the reference run's one mfa.login_verified row, got %d", len(success))
		}
		audits := in.after.Tables["AuditEvent"]
		audits.Rows = append(slices.Clone(audits.Rows), success...)
		audits.Hash = "edited"
		bad := in
		bad.after = withTable(in.after, "AuditEvent", audits)
		if r := mfaVerifyStepReleasedDenialState(bad.before, bad.after); r == "" {
			t.Error("acceptState accepts a success audit row on a refused login")
		}
		if f := oracleDFindings(oracleFindingsWithout(t, bad, noop)); len(f) == 0 {
			t.Fatal("oracle (d) accepts a success audit row on a refused login")
		}
	})

	t.Run("red: MFASecret changed outside LastUsedStep, visible only through acceptState", func(t *testing.T) {
		rows := slices.Clone(in.after.Tables["MFASecret"].Rows)
		if len(rows) == 0 {
			t.Fatal("calibration premise: the case has an MFASecret row")
		}
		rows[0] = strings.Replace(rows[0], `"ID":`, `"Extra":1,"ID":`, 1)
		bad := in
		bad.after = withTable(in.after, "MFASecret", tableSnapshot{Table: "MFASecret", Hash: "edited", Rows: rows})
		if f := oracleDFindings(oracleFindingsWithout(t, bad, noop)); len(f) == 0 {
			t.Error("oracle (d) accepts an MFASecret change outside LastUsedStep")
		}
		// Planted defect: the same end state with acceptState cleared is
		// accepted, because MFASecret is an excluded table. That is what the
		// field adds over the table set.
		if f := oracleDFindings(oracleFindingsWithout(t, bad, dropAcceptState)); len(f) > 0 {
			t.Errorf("calibration: without acceptState the row should take this end state, so the forgery tests nothing: %v", f)
		}
	})
}
