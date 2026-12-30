package faultops

// refused_grant_undo_oracle_test.go — oracle (d) for a refused grant-issuing op
// (#6267, PASSKEY-REAUTH-UNDO-1 item 2).
//
// Oracle (d) accepts an effect-then-error run whose state is either the pre-fault
// state or the fault-free reference state: for most ops the error answer is an
// ambiguous outcome and both are consistent. A grant-issuing op is different: its
// error answer is a refusal, so the reference state (a live step-up grant, a
// session stamped SecondFactor) is a proof the caller was told it did not get. Before
// PASSKEY-UNDO-1 the passkey re-authentication's grant transaction could commit,
// report an error and keep exactly that state, and the sweep accepted it as "the new
// state" (TestWebAuthnBeginAndDeleteOpsFaultSweep was green on the unfixed code).
//
// refusalMustUndoGrant derives the ops from consumeFirstExemptions: an entry that
// declares consumedStepUpGrantRows says the op's own undo consumes the grant a
// refused write landed. For those ops a refused run that reads as the reference is
// accepted only through consumeFirstAccountsForDiff (the grant row is consumed, which
// the snapshot cannot see because it drops time columns, and everything else equals
// the pre-fault state). It does not judge a successful run, a run left at the
// pre-fault state, or ops without such an entry.

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// refusalMustUndoGrant reports whether op's refusal must leave no grant or stamp.
func refusalMustUndoGrant(op string) bool {
	e := consumeFirstExemptionFor(op)
	return e != nil && e.consumedStepUpGrantRows > 0
}

// TestRefusedGrantOracle_RefusedReauthKeepingTheReferenceStateFails drives the
// passkey re-authentication whose grant transaction commits and reports an error.
// Green: the real run (the undo consumed the grant and cleared the stamp) passes the
// oracle. Red: the same run with the reference run's stamped Session and a live grant,
// the state the unfixed code left, is reported by oracle (d).
func TestRefusedGrantOracle_RefusedReauthKeepingTheReferenceStateFails(t *testing.T) {
	if !refusalMustUndoGrant(restWebAuthnReauthFinishKey) {
		t.Fatal("reauth/finish lost its consumedStepUpGrantRows entry: the rule no longer covers the op it was built for")
	}
	in, outcome, reason := driveFaultCase(t, restWebAuthnReauthFinishKey, "WithTransaction", 1, faultstorage.KindEffectThenError)
	if outcome != driveObserved {
		t.Fatalf("could not drive the tuple (%s: %s): a pin that cannot run proves nothing", outcome, reason)
	}
	if in.result.Success {
		t.Fatal("the re-authentication reported success although its grant write reported failure")
	}
	if f := oracleFindingsWithout(t, in, func() func() { return func() {} }); len(f) > 0 {
		t.Fatalf("the oracle reports the fixed run: %v", f)
	}

	defer func(orig func(oracleInput) (int, error)) { stepUpLiveGrants = orig }(stepUpLiveGrants)
	stepUpLiveGrants = func(oracleInput) (int, error) { return 1, nil }
	kept := in
	kept.after = withTable(in.after, "Session", in.refAfter.Tables["Session"])
	if hashExcludingColumns(kept.after, outcomeLogTables, nil) != hashExcludingColumns(in.refAfter, outcomeLogTables, nil) {
		t.Fatalf("the synthesized unfixed state is not the reference state (diff %v): the red case below would test another branch",
			diffTables(in.refAfter, kept.after))
	}
	f := oracleFindingsWithout(t, kept, func() func() { return func() {} })
	if len(f) == 0 || !strings.Contains(f[0], "was REFUSED") {
		t.Fatalf("the oracle ACCEPTED a refused re-authentication that kept its live grant and session stamp: %v", f)
	}
}
