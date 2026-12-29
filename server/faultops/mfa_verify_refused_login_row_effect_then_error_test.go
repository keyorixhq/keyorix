package faultops

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const mfaVerifyOp = "REST POST /auth/mfa/verify"

// auditRowSequenceID matches the serial id of a canonical AuditEvent row.
var auditRowSequenceID = regexp.MustCompile(`,"ID":[0-9]+,`)

// diffTablesIgnoringAuditSequenceID is diffTables with one column of one table
// left out of the comparison: AuditEvent.ID. On Postgres a sequence value is never
// given back, so an effect-then-error LogAuditEvent (the insert ran, then the
// transaction rolled back) burns a value and the next audit row is stored under
// the following id; the plain error never ran the insert. SQLite re-uses the value,
// which is why only a Postgres run shows it. Every other column of every audit row,
// and every other table, stays byte-compared, so a missing, extra or different row
// still differs.
func diffTablesIgnoringAuditSequenceID(a, b dbSnapshot) []string {
	var diffs []string
	for name, ta := range a.Tables {
		tb := b.Tables[name]
		if name == "AuditEvent" {
			if !slices.Equal(auditRowsWithoutID(ta.Rows), auditRowsWithoutID(tb.Rows)) {
				diffs = append(diffs, name)
			}
			continue
		}
		if ta.Hash != tb.Hash {
			diffs = append(diffs, name)
		}
	}
	return diffs
}

func auditRowsWithoutID(rows []string) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = auditRowSequenceID.ReplaceAllString(r, ",")
	}
	slices.Sort(out)
	return out
}

// TestMFAVerifyRefusedLoginRow_EffectThenError_IsThePostVerdictDenial proves the
// effect_then_error_exclusion row post_auth_mfa_verify_logauditevent: an
// effect-then-error fault on the MFA login's mfa.login_verified row (LogAuditEvent#1)
// ends exactly like the plain error at the same call and like the accepted
// CreateSession#1 error, oracle (d) accepts it only through the row, and a session
// left behind, or an unspent code with a success audit row, still fails it.
func TestMFAVerifyRefusedLoginRow_EffectThenError_IsThePostVerdictDenial(t *testing.T) {
	in, outcome, reason := driveFaultCase(t, mfaVerifyOp, "LogAuditEvent", 1, faultstorage.KindEffectThenError)
	if outcome != driveObserved {
		t.Fatalf("LogAuditEvent#1/effect-then-error was not observed (%s: %s)", outcome, reason)
	}
	if in.result.Success || !strings.HasPrefix(in.result.Detail, "HTTP 401") {
		t.Fatalf("want the wrong-code 401, got success=%v %s", in.result.Success, in.result.Detail)
	}
	rowIdx := slices.IndexFunc(effectThenErrorExtraExclusions, func(e effectThenErrorExclusion) bool {
		return e.op == mfaVerifyOp && e.method == "LogAuditEvent"
	})
	if rowIdx < 0 {
		t.Fatal("the post_auth_mfa_verify_logauditevent row is not registered")
	}
	noop := func() func() { return func() {} }

	t.Run("green: the oracle accepts the post-verdict denial", func(t *testing.T) {
		if r := mfaVerifyPostVerdictDenialState(in.before, in.after); r != "" {
			t.Fatalf("acceptState rejects the real end state: %s", r)
		}
		if f := oracleFindingsWithout(t, in, noop); len(f) > 0 {
			t.Fatalf("oracle findings on the real end state: %v", f)
		}
	})

	t.Run("same end state as the plain error and CreateSession#1", func(t *testing.T) {
		for _, c := range []struct {
			method string
			kind   faultstorage.FaultKind
		}{
			{"LogAuditEvent", faultstorage.KindError},
			{"CreateSession", faultstorage.KindError},
		} {
			t.Run(c.method+"/"+c.kind.String(), func(t *testing.T) {
				other, o, r := driveFaultCase(t, mfaVerifyOp, c.method, 1, c.kind)
				if o != driveObserved {
					t.Fatalf("%s#1/%s was not observed (%s: %s)", c.method, c.kind, o, r)
				}
				if other.result.Detail != in.result.Detail {
					t.Errorf("%s#1/%s answers %q, the effect-then-error case %q", c.method, c.kind, other.result.Detail, in.result.Detail)
				}
				if d := diffTablesIgnoringAuditSequenceID(other.after, in.after); len(d) > 0 {
					t.Errorf("%s#1/%s ends in a different state: tables %v differ", c.method, c.kind, d)
				}
			})
		}
	})

	// Call 2 is the auth.login row written after the commit; calls 3 to 5 never fire,
	// and the harness wraps ordinal 6 and later back onto calls 1, 2, ...
	t.Run("only call 1 reaches the error branch", func(t *testing.T) {
		for nth := 2; nth <= 5; nth++ {
			t.Run(fmt.Sprintf("LogAuditEvent#%d", nth), func(t *testing.T) {
				later, o, _ := driveFaultCase(t, mfaVerifyOp, "LogAuditEvent", nth, faultstorage.KindEffectThenError)
				if o == driveObserved && !later.result.Success {
					t.Errorf("LogAuditEvent#%d/effect-then-error reports a failure (%s): the row was traced at call 1 only", nth, later.result.Detail)
				}
			})
		}
	})

	t.Run("red: without the row", func(t *testing.T) {
		if f := oracleDFindings(oracleFindingsWithout(t, in, func() func() { return withoutEffectThenErrorRow(rowIdx) })); len(f) == 0 {
			t.Fatal("oracle (d) accepts the case without the row: the row is not load-bearing")
		}
	})

	t.Run("red: a session left behind", func(t *testing.T) {
		bad := in
		bad.after = withTable(in.after, "Session", in.refAfter.Tables["Session"])
		if len(bad.after.Tables["Session"].Rows) <= len(in.before.Tables["Session"].Rows) {
			t.Fatal("the reference run minted no session to leave behind")
		}
		if f := oracleDFindings(oracleFindingsWithout(t, bad, noop)); len(f) == 0 {
			t.Fatal("oracle (d) accepts a 401 that left a live session")
		}
	})

	t.Run("red: an unspent code with a success audit row", func(t *testing.T) {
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
		bad.after = withTable(withTable(in.after, "MFASecret", in.before.Tables["MFASecret"]), "AuditEvent", audits)
		if f := oracleDFindings(oracleFindingsWithout(t, bad, noop)); len(f) == 0 {
			t.Fatal("oracle (d) accepts an unspent code with an mfa.login_verified success row on a 401")
		}
	})
}
