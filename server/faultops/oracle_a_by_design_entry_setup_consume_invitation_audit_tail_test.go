// One file per row family (CORE-TAILS-DEC25-1 item 4): the nine inputs of the
// invitation_accept variant of POST /auth/setup/consume that the exhaustive sweep
// (TestOpFaultSweep, every method x nth 1-5 x kind) still reported after the
// pre-account and link-spend rows existed. New files only; never a shared list.
// See registry_entries_test.go.
package faultops

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const (
	setupInvitationAuditTailDesign = "internal/core/setup_consume.go completeInvitationAccept: the account create, the link " +
		"spend, the grants and the accept each commit their audit row in the same transaction as the write (#4718, " +
		"withAuditedMutation), so a refused or failed audit row or transaction refuses that step; a failed step runs " +
		"abandonInvitationAccept (grants reverted, account removed with its baseline role and password history), and " +
		"every storage error or panic on the path is typed ErrSetupPostVerdict by runInvitationAcceptStep. " +
		"server/http/handlers/auth.go ConsumeSetup answers it with the dead-link 400, keeps the per-IP slot and audits " +
		"setup_token.consume_error"
	setupInvitationAuditTailWhy = "The token was valid and a fault hit the audit row or the transaction of one accept step: " +
		"that step is refused and the accept is undone like any failed one, leaving no account, role, grant or session " +
		"(the sweep diff names only LoginAttempt and AuditEvent). What remains is exactly what a dead link costs: the " +
		"same 400, the LoginAttempt slot kept, a failure audit. Answering or charging it differently would tell the " +
		"caller the token was valid."
	setupInvitationAuditTailProvingTest = "internal/core/TestCompleteInvitationAccept_AccountRowRefused_NothingCreatedAndLinkLive; " +
		"internal/core/TestCompleteInvitationAccept_ConsumeRowRefused_UndoneAndLinkLive; " +
		"internal/core/TestCompleteInvitationAccept_AcceptRowRefused_Undone; " +
		"internal/core/TestCompleteInvitationAccept_FailureAtEachStep_UndoesAndSaysWhatHappened; " +
		"internal/core/TestCompleteInvitationAccept_PanicAtEachStep_UndoesTheAccept"
)

// setupInvitationAuditTailTuples are the (method, nth, kinds) of the nine swept
// inputs: LogAuditEvent#1 and #2 (all three kinds), WithTransaction#3 (error and
// panic) and MarkSetupTokenConsumed#1 effect-then-error, whose error and panic
// siblings are rows in oracle_a_by_design_entry_setup_consume_invitation_marksetuptokenconsumed_test.go.
var setupInvitationAuditTailTuples = []struct {
	method string
	nth    int
	kinds  []faultstorage.FaultKind
}{
	{"LogAuditEvent", 1, allThreeKinds},
	{"LogAuditEvent", 2, allThreeKinds},
	{"MarkSetupTokenConsumed", 1, []faultstorage.FaultKind{faultstorage.KindEffectThenError}},
	{"WithTransaction", 3, errorAndPanic},
}

func init() {
	for _, tu := range setupInvitationAuditTailTuples {
		for _, kind := range tu.kinds {
			name := fmt.Sprintf("post_auth_setup_consume_invitation_audit_tail_%s_%d_%s", strings.ToLower(tu.method), tu.nth,
				strings.ReplaceAll(kind.String(), "-", "_"))
			registerOracleAByDesign(name, oracleAByDesignError{
				op: setupInvitationOpKey, method: tu.method, kind: kind, nth: tu.nth,
				tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
				wrongCredentialResponse: setupConsumeDeadLinkResponse,
				designComment:           setupInvitationAuditTailDesign,
				provingTest:             setupInvitationAuditTailProvingTest,
				why:                     setupInvitationAuditTailWhy,
			})
		}
	}
}
