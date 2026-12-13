// login_reservation_effect_then_error_test.go — the effect-then-error
// tuples #2956 added to the exhaustive login-op sweep (AUTH-AUDIT-1, comment on
// #2956), now passing every oracle with NO by-design row and NO tolerance:
//
//   - ReserveLoginAttempt#1/effect-then-error on /auth/login, /auth/mfa/verify,
//     /auth/webauthn/login/finish: the reservation row landed but the write
//     reported an error, so the request had no id to release when it delivered
//     the login, and a success stayed counted. Fixed by identifiable
//     reservations: core generates the key before the write and retries once
//     with it (internal/core/rate_limit.go ReserveLoginAttempt), and storage is
//     idempotent per key (local_login_attempts.go).
//
// /auth/mfa/verify's CreateSession#1/effect-then-error left this list with
// AUDIT-FAILCLOSED-LOGIN-1 (#4718): its insert now runs inside the login's
// audited transaction, so the statement's error rolls it back and nothing landed.
// TestMFAVerifyCreateSessionEffectThenError_RollsBackLikeTheError pins that.
// /auth/login's left with AUDIT-OUTAGE-FOLLOWUP-1 item 3 for the same reason (the
// password login commits its session with its auth.login row);
// TestPasswordLoginCreateSessionEffectThenError_RollsBackLikeTheError pins it.
package faultops

import (
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

func TestLoginEffectThenErrorTuples_PassEveryOracleWithoutARow(t *testing.T) {
	cases := []struct{ op, method string }{
		{"REST POST /auth/login", "ReserveLoginAttempt"},
		{"REST POST /auth/mfa/verify", "ReserveLoginAttempt"},
		{"REST POST /auth/webauthn/login/finish", "ReserveLoginAttempt"},
	}
	for _, c := range cases {
		t.Run(c.op+"/"+c.method, func(t *testing.T) {
			in, outcome, reason := driveFaultCase(t, c.op, c.method, 1, faultstorage.KindEffectThenError)
			if outcome != driveObserved {
				t.Fatalf("could not drive %s %s#1/effect-then-error (%s: %s): a pin that cannot run proves nothing",
					c.op, c.method, outcome, reason)
			}
			if !in.result.Success {
				t.Errorf("the write committed, so the login must be delivered; got failure %q", in.result.Detail)
			}
			sink := &driveSink{t: t}
			checkOraclesReporting(sink, in)
			for _, f := range sink.findings {
				t.Error(f)
			}
		})
	}
}

// TestMFAVerifyCreateSessionEffectThenError_RollsBackLikeTheError: the MFA login's
// session insert runs inside its audited transaction (#4718), so an insert that
// lands and then reports an error is rolled back: the login is denied like the
// insert's plain error (no session, slot and lockout counted, auth.login_error), and
// every oracle passes with the effect-then-error exclusion that names that end state
// (effect_then_error_exclusion_entry_post_auth_mfa_verify_createsession_test.go).
func TestMFAVerifyCreateSessionEffectThenError_RollsBackLikeTheError(t *testing.T) {
	const op = "REST POST /auth/mfa/verify"
	in, outcome, reason := driveFaultCase(t, op, "CreateSession", 1, faultstorage.KindEffectThenError)
	if outcome != driveObserved {
		t.Fatalf("could not drive %s CreateSession#1/effect-then-error (%s: %s): a pin that cannot run proves nothing", op, outcome, reason)
	}
	if in.result.Success {
		t.Fatalf("the insert rolled back with its transaction, so the login must be denied; got success")
	}
	if diff := diffTables(in.before, in.after); slices.Contains(diff, "Session") {
		t.Fatalf("a session row exists after the rolled-back insert (tables differing from before: %v)", diff)
	}
	sink := &driveSink{t: t}
	checkOraclesReporting(sink, in)
	for _, f := range sink.findings {
		t.Error(f)
	}
}

// TestPasswordLoginCreateSessionEffectThenError_RollsBackLikeTheError: the password
// login's session insert runs inside the transaction that writes its auth.login row
// (AUDIT-OUTAGE-FOLLOWUP-1 item 3), so an insert that lands and then reports an
// error is rolled back: the login is denied like the insert's plain error (no
// session, slot counted, auth.login_error), and every oracle passes with the
// effect-then-error exclusion that names that end state
// (effect_then_error_exclusion_entry_post_auth_login_createsession_test.go).
func TestPasswordLoginCreateSessionEffectThenError_RollsBackLikeTheError(t *testing.T) {
	const op = "REST POST /auth/login"
	in, outcome, reason := driveFaultCase(t, op, "CreateSession", 1, faultstorage.KindEffectThenError)
	if outcome != driveObserved {
		t.Fatalf("could not drive %s CreateSession#1/effect-then-error (%s: %s): a pin that cannot run proves nothing", op, outcome, reason)
	}
	if in.result.Success {
		t.Fatalf("the insert rolled back with its transaction, so the login must be denied; got success")
	}
	if diff := diffTables(in.before, in.after); slices.Contains(diff, "Session") {
		t.Fatalf("a session row exists after the rolled-back insert (tables differing from before: %v)", diff)
	}
	sink := &driveSink{t: t}
	checkOraclesReporting(sink, in)
	for _, f := range sink.findings {
		t.Error(f)
	}
}
