package handlers

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The MFA reset fixture generates TOTP codes and core verifies them. Both must
// read one pinned clock: with the wall clock, a 30 s step boundary between
// "generate" and "verify" made TestContractMFAReset_RequestApproveListCancel
// fail with "invalid code" (nightly CI, 2026-12-13).
func TestMFAResetHandlerWorld_CoreClockIsPinned(t *testing.T) {
	w := newMFAResetHandlerWorld(t)
	first := w.cs.EffectiveNow()
	time.Sleep(5 * time.Millisecond)
	require.True(t, first.Equal(w.cs.EffectiveNow()),
		"core reads the wall clock, so a TOTP step can change between a code being generated and verified")
}
