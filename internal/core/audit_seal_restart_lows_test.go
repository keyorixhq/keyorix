package core

// RESTART-CHAIN-LOWS-1: the restart's own error prefix, the resume command a
// part-way failure names, the completion record and the put-back diagnosis
// (ADR-134 §4.4, §10.2 rows 9-12).

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRestartChain_CheckpointFailure_RestartPrefix: a failure in step 2 of a
// restart, or of its resume, is reported as the restart's, not under the
// accept-loss prefix the shared re-seal used.
func TestRestartChain_CheckpointFailure_RestartPrefix(t *testing.T) {
	boom := errors.New("injected crash")
	f := brokenAtFive(t)
	line, digest := f.signedRestart(5)
	f.c.auditSealHook = func(s string) error {
		if s == "checkpoint" {
			return boom
		}
		return nil
	}
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.ErrorIs(t, err, boom)
	assert.Contains(t, err.Error(), "restart-chain: write the checkpoint and the high-water mark")
	assert.NotContains(t, err.Error(), "accept-loss")

	_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.ErrorIs(t, err, boom)
	assert.Contains(t, err.Error(), "restart-chain: write the checkpoint and the high-water mark")
	assert.NotContains(t, err.Error(), "accept-loss")
}

// TestRestartChain_StepFailure_NamesResumeDigest: a restart, or a resume,
// that stops after the record was written names the record digest to pass to
// --resume-seal, at every step from the record to the verification state, and
// that digest completes it.
func TestRestartChain_StepFailure_NamesResumeDigest(t *testing.T) {
	boom := errors.New("injected crash")
	for _, step := range []string{"record", "checkpoint", "high-water", "publish", "verify-state"} {
		t.Run(step, func(t *testing.T) {
			f := brokenAtFive(t)
			line, digest := f.signedRestart(5)
			fail := func(s string) error {
				if s == step {
					return boom
				}
				return nil
			}
			f.c.auditSealHook = fail
			_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
			require.ErrorIs(t, err, boom)
			assert.Contains(t, err.Error(), "segment restart seal #1 (record "+digest+") is unfinished")
			assert.Contains(t, err.Error(), "--resume-seal "+digest)

			if step != "record" {
				_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
				require.ErrorIs(t, err, boom, "the resume stops at the same step")
				assert.Contains(t, err.Error(), "--resume-seal "+digest)
			}
			f.c.auditSealHook = nil
			f.requireUnfinished(digest)
			_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
			require.NoError(t, err)
		})
	}
}
