package faultops

import "testing"

// TestAccountLifecycleOpsFaultSweep drives the ops of ops_account_lifecycle_test.go
// through every injected storage fault: no setup link may be issued without its audit
// row, and a refused row must leave the previous link live.
func TestAccountLifecycleOpsFaultSweep(t *testing.T) {
	sweepOpsNoPartialCommit(t, restResendSetupLinkKey)
}
