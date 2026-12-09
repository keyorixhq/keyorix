// setup_invitation_inviter_read_fault_test.go -- pins the oracle (a) by-design
// row for the inviter-active read of invitation accept (#4507).
//
// completeInvitationAccept reads the inviter's account (requireInviterActive ->
// GetUser#1) before the username is derived and before the account is created.
// A fault on that read refuses the accept with the dead-link 400 and writes only
// the LoginAttempt slot and the failure audit row. The registered row
// post_auth_setup_consume_invitation_getuser_1_* is the only thing that lets
// oracle (a) accept that diff, so the run below fails when the row is missing.
package faultops

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

func TestSetupInvitationInviterReadFaultIsPreAccountRefusal(t *testing.T) {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError} {
		t.Run(kind.String(), func(t *testing.T) {
			data := legacyFuzzInputFor(t, setupInvitationOpKey, "GetUser", 1, kind)
			t.Log(traceFuzzOp(data))
			observed := false
			runOneFuzzIterationWithWorlds(t, data, nil, nil, func(in oracleInput) {
				observed = true
				if !strings.HasPrefix(in.result.Detail, "HTTP 400:") {
					t.Errorf("GetUser#1 %s answered %q, want the dead-link HTTP 400", kind, in.result.Detail)
				}
			})
			if !observed {
				t.Fatalf("GetUser#1 %s: the oracle never ran (fault did not fire or the run was skipped)", kind)
			}
		})
	}
}
