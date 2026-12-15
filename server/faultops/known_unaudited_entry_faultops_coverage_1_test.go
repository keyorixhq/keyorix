// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

// FAULTOPS-COVERAGE-1 (#5335): ops that entered opCatalog this session and succeed
// without an AuditEvent row. Added from init() in a file of their own so the shared
// knownUnauditedOperations literal is not edited. Each reason is specific to the op;
// TestKnownUnauditedOperationsAreStillUnaudited keeps every key honest.
func init() {
	// Ceremony and redirect STARTS. Nothing is granted, changed or revealed: the
	// request stores one single-use, short-lived state row and (for the login routes)
	// charges the per-IP login budget (LoginAttempt), which is where abuse of them is
	// tracked. What the ceremony yields, the finish or callback, is audited.
	for _, key := range []string{
		"REST GET /auth/sso/{provider}/login",
		"REST GET /auth/saml/{provider}/login",
		restWebAuthnRegisterBeginKey,
		restWebAuthnReauthBeginKey,
		restWebAuthnLoginBeginKey,
		restWebAuthnPasswordlessBeginKey,
	} {
		knownUnauditedOperations[key] = true
	}
}
