// One file per row family (CORE-TAILS-DEC25-2 item 3): the invitation_accept variant
// of POST /auth/setup/consume when the link-spend transaction itself fails
// (WithTransaction#3, consumeInspectedToken's audited spend: the injected panic's
// stack runs setup_token.go:380 through mutation_audit_tx.go) or reports an error after its write
// (MarkSetupTokenConsumed#1 effect-then-error). Since #4718 the spend and its
// setup_token.consumed row commit together, so the spend is rolled back with the
// error and the link stays live: the same decision as the MarkSetupTokenConsumed#1
// error/panic rows (oracle_a_by_design_entry_setup_consume_invitation_marksetuptokenconsumed_test.go),
// which exclude effect-then-error on the older premise that it spends the link.
// New files only; never a shared list. See registry_entries_test.go.
package faultops

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

func init() {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		name := fmt.Sprintf("post_auth_setup_consume_invitation_withtransaction_3_%s", strings.ReplaceAll(kind.String(), "-", "_"))
		registerOracleAByDesign(name, oracleAByDesignError{
			op: setupInvitationOpKey, method: "WithTransaction", kind: kind, nth: 3,
			tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
			wrongCredentialResponse: setupConsumeDeadLinkResponse,
			designComment:           setupInvitationSpendRowDesign,
			provingTest:             setupInvitationSpendProvingTest,
			why:                     setupInvitationSpendWhy,
		})
	}
	registerOracleAByDesign("post_auth_setup_consume_invitation_marksetuptokenconsumed_1_effect_then_error", oracleAByDesignError{
		op: setupInvitationOpKey, method: "MarkSetupTokenConsumed", kind: faultstorage.KindEffectThenError, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: setupConsumeDeadLinkResponse,
		designComment:           setupInvitationSpendRowDesign,
		provingTest:             setupInvitationSpendProvingTest,
		why:                     setupInvitationSpendWhy,
	})
}
