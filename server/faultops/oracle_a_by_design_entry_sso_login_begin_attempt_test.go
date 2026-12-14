// One file per op's row family; never a shared list. See registry_entries_test.go.
//
// FAULTOPS-COVERAGE-2 (#5335): REST GET /auth/sso/{provider}/login and
// REST GET /auth/saml/{provider}/login. The handler records the begin attempt on the per-IP
// budget (RecordSSOBeginAttempt, a LoginAttempt row) BEFORE core.BeginSSO/BeginSAML stores the
// SSOLoginState row. A refused SSOLoginState write therefore leaves the attempt row behind and
// answers an error. That is the budget doing its job, not a partial commit of a login: no
// login state, no session and no credential exists afterwards.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	const design = "internal/core/rate_limit.go RecordSSOBeginAttempt: \"Recorded on every call regardless of outcome " +
		"(unknown-provider or success) -- the request itself is the abuse signal.\" server/http/handlers/sso.go " +
		"BeginSSO (and BeginSAML) record the attempt before core stores the login state."
	const proving = "internal/core/TestRateLimit_SSOBegin_BlocksAtBudgetAndExpiresWithWindow (the recorded attempt is what the budget counts)"
	for _, op := range []struct{ name, key string }{
		{"sso", restSSOLoginBeginKey},
		{"saml", restSAMLLoginBeginKey},
	} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
			registerOracleAByDesign("sso_login_begin_attempt_"+op.name+"_createssologinstate_"+kind.String(), oracleAByDesignError{
				op: op.key, method: "CreateSSOLoginState", kind: kind, nth: 1,
				tables:              []string{"LoginAttempt"},
				judgedUnderIOFaults: true,
				designComment:       design,
				provingTest:         proving,
				why: "The begin attempt is counted on the per-IP budget whatever the outcome, so the LoginAttempt row stays when " +
					"the login-state write is refused. The caller got an error and holds no state, nonce or redirect, so there is " +
					"no half-started login: the only residue is the throttle count the request is meant to leave.",
			})
		}
	}
}
