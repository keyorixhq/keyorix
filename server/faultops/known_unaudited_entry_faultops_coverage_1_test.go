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
	// A signed checkpoint is recorded in its own tamper-evident AuditCheckpoint row
	// (key version, head hash, chained count) and the verification-state row, not as an
	// AuditEvent. That the act of writing one leaves no AuditEvent naming the caller is a
	// real gap, reported in SESSION-FAULTOPS-COVERAGE-1.md (LEFTOVERS) rather than fixed
	// here: the handler and core are outside this session's scope.
	knownUnauditedOperations[restWriteAuditCheckpointKey] = true
	knownUnauditedOperations[grpcWriteAuditCheckpointKey] = true
}
