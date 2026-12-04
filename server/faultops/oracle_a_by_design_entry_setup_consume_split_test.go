// AUDIT-FAILCLOSED-ACCOUNTS-1 (#4718, ask 4718-setup-consume-split (a)): the
// password-setup consume is two commits, so it has fault points the single
// transaction did not: the link re-read in commit 1 and commit 2's own transaction,
// re-sweep and audit rows. Each is the same decision as
// oracle_a_by_design_entry_setup_consume_test.go (a post-verdict failure answered
// like a dead link). New file only; never a shared list. See registry_entries_test.go.
package faultops

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const (
	setupConsumeSplitDesign = "internal/core/setup_consume.go completePasswordSetup: commit 1 re-reads the link and " +
		"revokes every PAT and session with an owed user.credentials_revoked row (runOwedAuditMutation); commit 2 " +
		"spends the link, sets the password, re-sweeps PATs and sessions and creates the session or MFA challenge " +
		"with setup_token.consumed and account.setup_completed (withAuditedMutation, fail closed). A failure of either " +
		"is ErrSetupPostVerdict, answered by ConsumeSetup with the dead-link 400, the per-IP slot kept and " +
		"setup_token.consume_error audited"
	setupConsumeSplitWhy = "The token was valid and a storage fault (or a refused audit row of the grant) refused the " +
		"consume after it. At most commit 1 stays: the account's PATs and sessions ended (this fixture has none, so " +
		"only its user.credentials_revoked row shows), which narrows access and is idempotent. The link is still " +
		"active, the password unchanged, no session or challenge exists. Answering it differently would tell the " +
		"caller the token was valid."
	setupConsumeSplitProvingTest = "internal/core/TestCompleteSetup_FaultAtAnyWriteLeavesNothingAndTheLinkStillWorks; " +
		"internal/core/TestCompletePasswordSetup_GrantRowRefused_LinkLiveAndNothingGranted"
)

// setupConsumeSplitTuples are the (method, nth, kinds) the exhaustive sweep
// (KEYORIX_FAULTOPS_SWEEP_OPS='REST POST /auth/setup/consume' TestOpFaultSweep) found
// failing the split consume after the token was validated, beyond the nth-1 rows of
// oracle_a_by_design_entry_setup_consume_test.go. The call order is pinned:
// WithTransaction#1 is commit 1, #4 commit 2 and #5 its savepoint listing;
// LogAuditEvent#2/#3 are commit 2's two rows.
var setupConsumeSplitTuples = []struct {
	method string
	nth    int
	kinds  []faultstorage.FaultKind
}{
	{"GetSetupTokenByID", 1, allThreeKinds},
	{"WithTransaction", 4, errorAndPanic},
	{"WithTransaction", 5, panicOnly},
	{"RevokeAllPersonalAccessTokensForUser", 2, allThreeKinds},
	{"DeleteSessionsForUserExcept", 2, allThreeKinds},
	{"ListSessionTokenHashesForUser", 2, panicOnly},
	{"LogAuditEvent", 2, allThreeKinds},
	{"LogAuditEvent", 3, allThreeKinds},
}

func init() {
	const op = "REST POST /auth/setup/consume"
	for _, tu := range setupConsumeSplitTuples {
		for _, kind := range tu.kinds {
			name := fmt.Sprintf("post_auth_setup_consume_split_%s_%d_%s", strings.ToLower(tu.method), tu.nth,
				strings.ReplaceAll(kind.String(), "-", "_"))
			registerOracleAByDesign(name, oracleAByDesignError{
				op: op, method: tu.method, kind: kind, nth: tu.nth,
				tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
				wrongCredentialResponse: setupConsumeDeadLinkResponse,
				designComment:           setupConsumeSplitDesign,
				provingTest:             setupConsumeSplitProvingTest,
				why:                     setupConsumeSplitWhy,
			})
		}
	}
}
