package faultops

// accept_state_limits_forgery_test.go — forged worlds for the LoginAttempt and MFASecret
// limits of the acceptState predicates (STEPUP-GRANT-GUARD-1 item 3, FAULT-TRIAGE-1
// leftover). TestSessionTxPostVerdictRows_AcceptOnlyTheDecidedState forges the Session and
// AuditEvent limits and invitation_signin_rolled_back_state_test.go the invitation
// predicate; nothing forged the LoginAttempt cap ("at most the request's one slot, none
// removed") of postVerdictDenialState and setupConsumeOwedRecordOnly, or the MFASecret
// limit ("differs only in LastUsedStep") on the /auth/mfa/verify rows.
//
// Each case drives the real tuple, checks the real run passes, then plants ONE step beyond
// the limit into its end state and requires the row to refuse it and the oracle to report
// it: one LoginAttempt row more than the slot, a pre-fault LoginAttempt row gone, an
// MFASecret column other than LastUsedStep changed, the MFASecret row gone.
//
// What it does not do: forge a LastUsedStep VALUE one step off. The snapshot reduces that
// column to "set or not" (the real rows read {"LastUsedStep":false} before and true after),
// so a counter value is not representable in a forged snapshot and the predicates cannot
// judge it; the LastUsedStep presence is the limit this world can express.

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const forgedLoginAttemptRow = `{"ID":9000,"IP":"192.0.2.1","ReservationKey":true}`

// loginAttemptForgeries returns the worlds that exceed the LoginAttempt limit by one row.
func loginAttemptForgeries(in oracleInput) map[string]oracleInput {
	forged := map[string]oracleInput{}

	extra := in
	rows := slices.Clone(in.after.Tables["LoginAttempt"].Rows)
	for n := addedRows(in.before, in.after, "LoginAttempt"); n < 2; n++ {
		rows = append(rows, strings.Replace(forgedLoginAttemptRow, `"ID":9000`, fmt.Sprintf(`"ID":%d`, 9000+n), 1))
	}
	extra.after = withTable(in.after, "LoginAttempt", tableSnapshot{Table: "LoginAttempt", Hash: "forged", Rows: rows})
	forged["one LoginAttempt row more than the slot"] = extra

	// A pre-fault row that is gone: planted in the pre-fault world only, so the after
	// world is the real one and the row reads as removed.
	gone := in
	prior := append([]string{`{"ID":8999,"IP":"192.0.2.2","ReservationKey":true}`}, in.before.Tables["LoginAttempt"].Rows...)
	gone.before = withTable(in.before, "LoginAttempt", tableSnapshot{Table: "LoginAttempt", Hash: "forged", Rows: prior})
	forged["a pre-fault LoginAttempt row gone"] = gone
	return forged
}

// TestAcceptStateLimits_PostVerdictDenialRefusesLoginAttemptAndMFASecretForgeries drives the
// rows that use postVerdictDenialState or mfaVerifyStepReleasedDenialState.
func TestAcceptStateLimits_PostVerdictDenialRefusesLoginAttemptAndMFASecretForgeries(t *testing.T) {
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
	if len(population) != 18 {
		t.Fatalf("%d rows use the post-verdict denial state, want 18 (TestSessionTxPostVerdictRows_AcceptOnlyTheDecidedState)", len(population))
	}
	noop := func() func() { return func() {} }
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
			if r := e.acceptState(in.before, in.after); r != "" {
				t.Fatalf("premise: acceptState rejects the real end state: %s", r)
			}

			forged := loginAttemptForgeries(in)
			if len(in.after.Tables["MFASecret"].Rows) > 0 && e.op == mfaVerifyOp {
				mfaRows := slices.Clone(in.after.Tables["MFASecret"].Rows)
				if !strings.Contains(mfaRows[0], `"Activated":true`) {
					t.Fatalf("calibration premise: the MFASecret row is activated, got %s", mfaRows[0])
				}
				changed := in
				mfaRows[0] = strings.Replace(mfaRows[0], `"Activated":true`, `"Activated":false`, 1)
				changed.after = withTable(in.after, "MFASecret", tableSnapshot{Table: "MFASecret", Hash: "forged", Rows: mfaRows})
				forged["MFASecret changed outside LastUsedStep"] = changed

				removed := in
				removed.after = withTable(in.after, "MFASecret", tableSnapshot{Table: "MFASecret", Hash: "forged", Rows: nil})
				forged["the MFASecret row gone"] = removed
			}
			for name, bad := range forged {
				if matches(bad) {
					t.Errorf("%s: the row accepted it", name)
				}
				if f := oracleFindingsWithout(t, bad, noop); len(f) == 0 {
					t.Errorf("%s: the oracle reported nothing", name)
				}
			}
			// What the forged LoginAttempt worlds add over the table set: the row WITHOUT
			// its acceptState takes them (LoginAttempt is a table the row lists).
			restore := withoutAcceptState(e)
			defer restore()
			for _, name := range []string{"one LoginAttempt row more than the slot"} {
				if !matches(forged[name]) {
					t.Errorf("calibration: without acceptState the row should accept %q (the table set cannot count rows); the forgery tests nothing", name)
				}
			}
		})
	}
}

// TestAcceptStateLimits_SetupConsumeOwedRecordOnlyPinsOneSlotAndOneRecord forges the end
// states of the setup-consume WithTransaction effect-then-error exclusion on hand-built
// snapshots: its two tables are excluded from oracle (d), so setupConsumeOwedRecordOnly is
// the only thing that bounds them, and no real run reaches the rejecting branches.
func TestAcceptStateLimits_SetupConsumeOwedRecordOnlyPinsOneSlotAndOneRecord(t *testing.T) {
	snap := func(attempts, pending []string) dbSnapshot {
		return dbSnapshot{Tables: map[string]tableSnapshot{
			"LoginAttempt":      {Table: "LoginAttempt", Rows: attempts},
			"PendingAuditEvent": {Table: "PendingAuditEvent", Rows: pending},
		}}
	}
	slot1, slot2, slot3 := `{"ID":1}`, `{"ID":2}`, `{"ID":3}`
	owed := `{"ID":10,"EventType":"user.credentials_revoked"}`
	owed2 := `{"ID":11,"EventType":"user.credentials_revoked"}`
	other := `{"ID":12,"EventType":"secret.read"}`
	before := snap([]string{slot1}, []string{`{"ID":9}`})
	pre := `{"ID":9}`
	cases := []struct {
		name   string
		after  dbSnapshot
		reject bool
	}{
		{"green: nothing changed", snap([]string{slot1}, []string{pre}), false},
		{"green: the charged slot", snap([]string{slot1, slot2}, []string{pre}), false},
		{"green: the owed record", snap([]string{slot1}, []string{pre, owed}), false},
		{"green: the slot and the record", snap([]string{slot1, slot2}, []string{pre, owed}), false},
		{"red: one slot more than the one charged", snap([]string{slot1, slot2, slot3}, []string{pre}), true},
		{"red: a pre-fault slot gone", snap(nil, []string{pre}), true},
		{"red: a pre-fault slot replaced by another", snap([]string{slot2}, []string{pre}), true},
		{"red: one owed record more than one", snap([]string{slot1}, []string{pre, owed, owed2}), true},
		{"red: a pre-fault pending row gone", snap([]string{slot1}, nil), true},
		{"red: a queued record of another type", snap([]string{slot1}, []string{pre, other}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason := setupConsumeOwedRecordOnly(before, tc.after)
			if tc.reject && reason == "" {
				t.Error("accepted a world beyond the limit")
			}
			if !tc.reject && reason != "" {
				t.Errorf("rejected the decided state: %s", reason)
			}
		})
	}
}

// TestAcceptStateLimits_SetupConsumeExclusionRefusesASecondSlotInTheOracle runs the same
// LoginAttempt forgery through the oracle on the real setup-consume tuple, so the cap is
// shown to bind in the registered exclusion and not only in the predicate.
func TestAcceptStateLimits_SetupConsumeExclusionRefusesASecondSlotInTheOracle(t *testing.T) {
	const op = "REST POST /auth/setup/consume"
	in, outcome, reason := driveFaultCase(t, op, "WithTransaction", 1, faultstorage.KindEffectThenError)
	if outcome != driveObserved {
		t.Fatalf("could not drive the tuple (%s: %s): a pin that cannot run proves nothing", outcome, reason)
	}
	noop := func() func() { return func() {} }
	if f := oracleFindingsWithout(t, in, noop); len(f) > 0 {
		t.Fatalf("the oracle reports the real run: %v", f)
	}
	for name, bad := range loginAttemptForgeries(in) {
		if f := oracleFindingsWithout(t, bad, noop); len(f) == 0 {
			t.Errorf("%s: the oracle reported nothing", name)
		}
	}
}
