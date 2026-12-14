// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// FAULTOPS-COVERAGE-2 (#5335). FinishWebAuthnPasswordlessLogin writes the ambient
	// MFAStepUpGrant AFTER the session, under besteffort.Run, exactly like
	// FinishWebAuthnLogin (ORPHAN-2, #2844; see the sibling entry for
	// post_auth_webauthn_login_finish_createmfastepupgrant): internal/core/webauthn.go
	// "webauthn.FinishWebAuthnPasswordlessLogin.CreateMFAStepUpGrant". When that write errors or
	// panics the login is still delivered and the run differs from the fault-free reference only
	// by the missing grant row; losing it costs a later step-up prompt, never access.
	// requireLogSubstring ties the exemption to besteffort.Run having absorbed THIS step.
	registerOpScopedBestEffort("post_auth_webauthn_passwordless_finish_createmfastepupgrant", opScopedBestEffortTable{
		op: "REST POST /auth/webauthn/passwordless/finish", method: "CreateMFAStepUpGrant", tables: []string{"MFAStepUpGrant"},
		requireLogSubstring: `best-effort step "webauthn.FinishWebAuthnPasswordlessLogin.CreateMFAStepUpGrant"`,
		pinnedKinds:         []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic},
	})
}
