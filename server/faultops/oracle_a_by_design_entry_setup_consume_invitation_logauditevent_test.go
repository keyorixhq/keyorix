// One file per row family (CORE-TAILS-DEC25-2 item 3): the invitation_accept variant
// of POST /auth/setup/consume when an audit row that commits with a step is refused
// (LogAuditEvent#1 and #2, #4718). Each tuple was read against the code path and
// replayed: the answer is the dead-link 400 and the diff is LoginAttempt plus the
// failure audit rows, nothing else. New files only; never a shared list. See
// registry_entries_test.go.
package faultops

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const (
	// LogAuditEvent#1 is the user.created row inside createUser's audited transaction.
	setupInvitationAccountRowDesign = "internal/core/setup_consume.go completeInvitationAccept: the account and its " +
		"user.created row commit together (createUser's audited path, #4718); a refused row creates nothing and " +
		"completeInvitationAccept returns ErrSetupPostVerdict. server/http/handlers/auth.go ConsumeSetup answers it " +
		"with the dead-link 400, keeps the per-IP slot and audits setup_token.consume_error"
	setupInvitationAccountRowWhy = "The token was valid, the audit log refused the user.created row, so the account " +
		"was never committed (an error, a panic, or a row written and then rolled back with its transaction): the link " +
		"is still live, the invitation pending, no account, grant or session. What remains is what a dead link costs: " +
		"the same 400, the LoginAttempt slot kept, a failure audit."
	setupInvitationAccountRowProvingTest = "internal/core/TestCompleteInvitationAccept_AccountRowRefused_NothingCreatedAndLinkLive"

	// LogAuditEvent#2 is the setup_token.consumed row inside the link-spend transaction.
	setupInvitationConsumeRowProvingTest = "internal/core/TestCompleteInvitationAccept_ConsumeRowRefused_UndoneAndLinkLive"
)

func init() {
	kinds := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}
	for _, kind := range kinds {
		suffix := strings.ReplaceAll(kind.String(), "-", "_")
		registerOracleAByDesign(fmt.Sprintf("post_auth_setup_consume_invitation_logauditevent_1_%s", suffix), oracleAByDesignError{
			op: setupInvitationOpKey, method: "LogAuditEvent", kind: kind, nth: 1,
			tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
			wrongCredentialResponse: setupConsumeDeadLinkResponse,
			designComment:           setupInvitationAccountRowDesign,
			provingTest:             setupInvitationAccountRowProvingTest,
			why:                     setupInvitationAccountRowWhy,
		})
		registerOracleAByDesign(fmt.Sprintf("post_auth_setup_consume_invitation_logauditevent_2_%s", suffix), oracleAByDesignError{
			op: setupInvitationOpKey, method: "LogAuditEvent", kind: kind, nth: 2,
			tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
			wrongCredentialResponse: setupConsumeDeadLinkResponse,
			designComment:           setupInvitationSpendRowDesign,
			provingTest:             setupInvitationConsumeRowProvingTest,
			why:                     setupInvitationSpendWhy,
		})
	}
}

// setupInvitationSpendRowDesign is the design text for a refusal inside the
// link-spend transaction (the setup_token.consumed row, or the transaction itself).
const setupInvitationSpendRowDesign = "internal/core/setup_token.go consumeInspectedToken spends the link and writes " +
	"setup_token.consumed in one audited transaction (#4718), run by completeInvitationAccept through " +
	"runInvitationAcceptStep: a refused row, a failed or a panicking transaction rolls the spend back and " +
	"abandonInvitationAccept removes the account just created (removeInvitationAcceptAccount); nothing was " +
	"granted yet and the link stays live. server/http/handlers/auth.go ConsumeSetup answers it with the " +
	"dead-link 400 and keeps the per-IP slot"
