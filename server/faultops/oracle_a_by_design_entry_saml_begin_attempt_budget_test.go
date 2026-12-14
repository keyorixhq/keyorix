// The per-IP begin budget of GET /auth/saml/{provider}/login (FAULTOPS-COVERAGE-1,
// #5335): the SAML sibling of oracle_a_by_design_entry_sso_begin_attempt_budget_test.go,
// the same handler order and the same CreateSSOLoginState#1 error and panic, differing
// table LoginAttempt only. A new file; never a shared list.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		registerOracleAByDesign("saml_begin_attempt_budget_"+kind.String(), oracleAByDesignError{
			op: restSAMLBeginKey, method: "CreateSSOLoginState", kind: kind, nth: 1,
			tables:        []string{"LoginAttempt"},
			designComment: ssoBeginBudgetDesign,
			provingTest:   ssoBeginBudgetProvingTest,
			why:           ssoBeginBudgetWhy,
		})
	}
}
