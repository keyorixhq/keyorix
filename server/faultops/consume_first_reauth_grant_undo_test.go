package faultops

// consume_first_reauth_grant_undo_test.go — the passkey re-authentication's
// effect-then-error tuple (its grant transaction commits, then reports failure)
// on the real worlds: the re-authentication is refused, no reauth grant is live,
// the session stamp is cleared, and the consume-first entry accounts for exactly
// that. Calibration: the same real snapshots with the grant still live, with the
// reference run's stamped Session, or with a second grant row are refused, so the
// entry cannot absorb a surviving grant or stamp.

import (
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestConsumeFirst_ReauthGrantEffectThenError_LeavesNoGrantOrStamp(t *testing.T) {
	in, outcome, reason := driveFaultCase(t, restWebAuthnReauthFinishKey, "WithTransaction", 1, faultstorage.KindEffectThenError)
	if outcome != driveObserved {
		t.Fatalf("could not drive the tuple (%s: %s): a pin that cannot run proves nothing", outcome, reason)
	}
	if in.result.Success {
		t.Fatal("the re-authentication reported success although its grant write reported failure")
	}
	var landed int64
	if err := in.world.db.Model(&models.MFAStepUpGrant{}).
		Where("purpose = ?", models.MFAStepUpPurposeReauth).Count(&landed).Error; err != nil || landed != 1 {
		t.Fatalf("reauth grant rows = %d (err %v): the tuple must be the one whose grant landed", landed, err)
	}
	live, err := stepUpLiveGrants(in)
	if err != nil || live != 0 {
		t.Fatalf("live grants after a refused re-authentication = %d (err %v): the refusal left a proof behind", live, err)
	}
	var stamped int64
	if err := in.world.db.Model(&models.Session{}).Where("second_factor = ?", true).Count(&stamped).Error; err != nil || stamped != 0 {
		t.Fatalf("stamped sessions after a refused re-authentication = %d (err %v): the stamp survived", stamped, err)
	}
	if in.before.Tables["Session"].Hash == in.refAfter.Tables["Session"].Hash {
		t.Fatal("the reference run did not stamp the session: the stamp calibration below would prove nothing")
	}
	if _, ok := consumeFirstAccountsForDiff(in); !ok {
		t.Fatal("the entry does not account for what the refused re-authentication leaves behind")
	}

	defer func(orig func(oracleInput) (int, error)) { stepUpLiveGrants = orig }(stepUpLiveGrants)
	t.Run("red: the landed grant is still live", func(t *testing.T) {
		stepUpLiveGrants = func(oracleInput) (int, error) { return 1, nil }
		if _, ok := consumeFirstAccountsForDiff(in); ok {
			t.Fatal("predicate ACCEPTED a live reauth grant after a refused re-authentication")
		}
	})
	t.Run("red: no world to ask fails closed", func(t *testing.T) {
		stepUpLiveGrants = func(oracleInput) (int, error) { return 0, errors.New("no world") }
		if _, ok := consumeFirstAccountsForDiff(in); ok {
			t.Fatal("predicate accepted without being able to prove the grant is consumed")
		}
	})
	stepUpLiveGrants = func(oracleInput) (int, error) { return 0, nil }
	t.Run("red: the stamp survived", func(t *testing.T) {
		bad := in
		bad.after = withTable(in.after, "Session", in.refAfter.Tables["Session"])
		if _, ok := consumeFirstAccountsForDiff(bad); ok {
			t.Fatal("predicate ACCEPTED the session still stamped after a refused re-authentication")
		}
	})
	t.Run("red: two grant rows landed", func(t *testing.T) {
		g := in.after.Tables["MFAStepUpGrant"]
		rows := append(append([]string{}, g.Rows...), `{"ID":99,"Purpose":"reauth","UserID":1}`)
		bad := in
		bad.after = withTable(in.after, "MFAStepUpGrant", tableSnapshot{Table: g.Table, Hash: g.Hash + "|extra", Rows: rows})
		if _, ok := consumeFirstAccountsForDiff(bad); ok {
			t.Fatal("predicate ACCEPTED two added grant rows where the cap is one")
		}
	})
}
