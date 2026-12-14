package faultops

import "testing"

// TestInvitationResendOpFaultSweep drives ops_invitation_resend_test.go through every
// injected storage fault: no new accept link without its audit row, and the previous
// link is never left superseded without a replacement.
func TestInvitationResendOpFaultSweep(t *testing.T) {
	sweepOpsNoPartialCommit(t, restResendInvitationKey)
}
