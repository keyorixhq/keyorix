// One file per op's row family; never a shared list. See registry_entries_test.go.
//
// FAULTOPS-COVERAGE-2 (#5335): the WebAuthn routes that reserve or spend a per-IP login-budget
// slot (ops_webauthn_ceremonies_test.go). The sweep over every storage method x call 1..5 x kind
// found only the shapes already pinned for REST POST /auth/webauthn/login/finish: the slot (a
// LoginAttempt row) stays counted when a request fails after it was reserved, together with the
// auth.login_error audit row for a post-verdict fault. No credential, session or step-up grant
// is left behind in any of them.
package faultops

import (
	"strings"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

func init() {
	errPanic := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic}
	const (
		beginDesign = "server/http/handlers/webauthn.go BeginWebAuthnLogin / BeginWebAuthnPasswordlessLogin (#2936): " +
			"\"the slot is KEPT, bound to the ceremony row Begin writes ... an unfinished Begin stays counted\""
		beginProving             = "server/http/handlers/TestBeginWebAuthnLogin_RateLimited_S13B"
		beginPasswordlessProving = "server/http/handlers/TestBeginWebAuthnPasswordlessLogin_RateLimited_S13B"
		beginWhy                 = "Begin reserves the per-IP login slot before it resolves the challenge or writes the ceremony row, and keeps " +
			"it: nothing here is earned by a credential, so handing it back would reopen the unlimited-call surface #2936 closed. " +
			"The refused call returns an error and holds no ceremony token, so the kept LoginAttempt row is the only state left " +
			"and it is the rate-limit count, not a partial commit."
		finishDesign = "server/http/handlers/webauthn.go FinishWebAuthnPasswordlessLogin: the slot is handed back only on " +
			"core.ErrWebAuthnLoginNotEvaluated or after a delivered session; a core.ErrLoginPostVerdict failure is audited " +
			"as auth.login_error (#2894) and answered like a failed assertion (#2880)"
		finishProving = "internal/core/TestFinishWebAuthnPasswordlessLogin_PostVerdictFaultCostsTheSameAsAFailedAssertion"
		finishWhy     = "The passkey assertion was evaluated before this write or read failed, so the request is a genuine login attempt and " +
			"keeps the IP slot it reserved (#2880); releasing it would let an attacker drive unlimited post-verification failures " +
			"without spending budget. The login is refused and answers like a failed assertion, with no session and no step-up " +
			"grant, so the kept LoginAttempt row (and the auth.login_error row naming the fault) is the only state left."
	)
	type shape struct {
		op, method string
		kinds      []faultstorage.FaultKind
		tables     []string
		outcome    []string
		pureRead   bool
		design     string
		proving    string
		why        string
	}
	slot := []string{"LoginAttempt"}
	audit := []string{"AuditEvent"}
	shapes := []shape{
		{restWebAuthnDeleteCredentialKey, "LogAuditEvent", errPanic, slot, audit, false,
			"server/http/handlers/auth.go settleCredentialCheck: \"Core audited it; the slot stays counted\" for " +
				"core.ErrLoginPostVerdict; internal/core/webauthn.go DeleteWebAuthnCredential audits the removal with the " +
				"removal in one transaction (fail closed for the last passkey, #4718)",
			"internal/core/TestDeleteWebAuthnCredential_LastOne_SessionPurgeFails_RemovalRefusedOldSessionCannotSurvive",
			"The password check passed and the removal's audit row was refused, so the removal rolled back with it: the passkey, " +
				"the WebAuthnEnabled flag and the sessions are untouched. The credential check keeps its slot and records the " +
				"post-verdict fault, so the kept LoginAttempt row and that error row are the only state left."},

		{restWebAuthnLoginBeginKey, "CreateWebAuthnSession", errPanic, slot, nil, false, beginDesign, beginProving, beginWhy},
		{restWebAuthnLoginBeginKey, "GetActiveMFAChallenge", errPanic, slot, nil, false, beginDesign, beginProving, beginWhy},
		{restWebAuthnLoginBeginKey, "GetUser", errPanic, slot, nil, false, beginDesign, beginProving, beginWhy},
		{restWebAuthnLoginBeginKey, "ListWebAuthnCredentials", errPanic, slot, nil, false, beginDesign, beginProving, beginWhy},
		{restWebAuthnPasswordlessBegin, "CreateWebAuthnSession", errPanic, slot, nil, false, beginDesign, beginPasswordlessProving, beginWhy},

		{restWebAuthnPasswordlessFinish, "ConsumeWebAuthnSession", errPanic, slot, nil, false, finishDesign, finishProving, finishWhy},
		{restWebAuthnPasswordlessFinish, "CreateSession", errPanic, slot, audit, false, finishDesign, finishProving, finishWhy},
		{restWebAuthnPasswordlessFinish, "GetUserPermissions", errPanic, slot, audit, false, finishDesign, finishProving, finishWhy},
		{restWebAuthnPasswordlessFinish, "GetUserRoles", errPanic, slot, audit, false, finishDesign, finishProving, finishWhy},
		{restWebAuthnPasswordlessFinish, "LogAuditEvent", errPanic, slot, audit, false, finishDesign, finishProving, finishWhy},
		{restWebAuthnPasswordlessFinish, "WithTransaction", errPanic, slot, audit, false, finishDesign, finishProving, finishWhy},
		{restWebAuthnPasswordlessFinish, "GetUser", errPanic, slot, audit, false, finishDesign, finishProving, finishWhy},
		{restWebAuthnPasswordlessFinish, "ListWebAuthnCredentials", []faultstorage.FaultKind{faultstorage.KindPanic}, slot, nil, false, finishDesign, finishProving, finishWhy},
	}
	for _, s := range shapes {
		for _, kind := range s.kinds {
			name := "webauthn_ceremonies_" + strings.ToLower(s.method) + "_" + kind.String() + "_" + strings.NewReplacer("/", "_", " ", "_", "{", "", "}", "").Replace(strings.ToLower(s.op))
			registerOracleAByDesign(name, oracleAByDesignError{
				op: s.op, method: s.method, kind: kind, nth: 1,
				tables: s.tables, outcomeLogs: s.outcome,
				pureReadEffectThenError: s.pureRead,
				designComment:           s.design,
				provingTest:             s.proving,
				why:                     s.why,
			})
		}
	}
}
