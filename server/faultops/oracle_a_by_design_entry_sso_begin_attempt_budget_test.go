// The per-IP begin budget of GET /auth/sso/{provider}/login, which entered opCatalog
// with FAULTOPS-COVERAGE-1 (#5335). BeginSSO's handler records the attempt BEFORE it
// stores the login state, so a CreateSSOLoginState failure answers 400 with the
// LoginAttempt (budget) row already written. Found by sweepOpsNoPartialCommit:
// CreateSSOLoginState#1 error and panic, differing table LoginAttempt only. A new file;
// never a shared list.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

const ssoBeginBudgetDesign = "internal/core/rate_limit.go RecordSSOBeginAttempt: \"Recorded on every call " +
	"regardless of outcome (unknown-provider or success) — the request itself is the abuse signal.\""

const ssoBeginBudgetProvingTest = "internal/core/TestRateLimit_SSOBegin_BlocksAtBudgetAndExpiresWithWindow"

const ssoBeginBudgetWhy = "The begin budget counts requests, not logins: a request that fails after being counted " +
	"must stay counted, or an attacker could trigger the failing path for free and walk around the limit. The row " +
	"is a counter that ages out of its window; it carries no credential and grants nothing. The failed begin " +
	"stored no login state, so there is nothing for a callback to consume."

func init() {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		registerOracleAByDesign("sso_begin_attempt_budget_"+kind.String(), oracleAByDesignError{
			op: restSSOBeginKey, method: "CreateSSOLoginState", kind: kind, nth: 1,
			tables:        []string{"LoginAttempt"},
			designComment: ssoBeginBudgetDesign,
			provingTest:   ssoBeginBudgetProvingTest,
			why:           ssoBeginBudgetWhy,
		})
	}
}
