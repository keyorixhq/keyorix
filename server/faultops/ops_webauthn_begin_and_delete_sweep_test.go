package faultops

import "testing"

// TestWebAuthnBeginAndDeleteOpsFaultSweep drives the ops of
// ops_webauthn_begin_and_delete_test.go through every injected storage fault.
func TestWebAuthnBeginAndDeleteOpsFaultSweep(t *testing.T) {
	sweepOpsNoPartialCommit(t,
		restWebAuthnRegisterBeginKey, restWebAuthnReauthBeginKey, restWebAuthnReauthFinishKey,
		restWebAuthnLoginBeginKey, restWebAuthnPasswordlessBeginKey,
		restWebAuthnCredentialDeleteKey)
}
