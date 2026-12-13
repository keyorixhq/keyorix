package auditverify_test

// FIX-AUDIT-VERIFY-1 (SEC-1): every signed proof that the trail was certified
// lives in the database being verified. A writer who erases all of it (the
// checkpoint rows, the high-water mark, the verification state row and its
// in-chain marker) and recomputes the unkeyed chain from genesis leaves a store
// that verified VALID with the key, truncated (A26) or rewritten at full length
// (S7, O04), and laundered a SEALED (S4) or BROKEN (S6) store the same way. The
// stores are forged here, in code, on each backend. With the key they are
// INDETERMINATE (no_signed_trace); an anchor held off the host (--anchor,
// --anchor-dir) still makes them BROKEN; a fresh and a healthy install stay VALID.

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// dbOnlyClaim is the not-proven clause that a run with no signed trace must not print.
const dbOnlyClaim = "could not have tampered undetectably"

// noSignedTrace is auditverify.ReasonCodeNoSignedTrace spelled out, so the file
// also compiles at the commit before the fix for the red proof.
const noSignedTrace = "no_signed_trace"

// wipeSignedTraceAndRechain is the SEC-1 forger: erase every signed record of
// earlier certification and the marker that says one existed, then recompute
// the chain from genesis so the walk links again.
func (e *truncEnv) wipeSignedTraceAndRechain(extraKeys, extraEvents []string) {
	e.t.Helper()
	e.eraseAllCheckpoints()
	e.eraseHighWater()
	e.eraseStateRow()
	e.exec("DELETE FROM audit_events WHERE event_type = ?", "system.audit_verification_state_initialized")
	for _, k := range extraKeys {
		e.exec("DELETE FROM system_metadata WHERE key = ?", k)
	}
	for _, ev := range extraEvents {
		e.exec("DELETE FROM audit_events WHERE event_type = ?", ev)
	}
	rechainFrom(e.t, e.db, 1)
}

// verifyOpts runs the offline verifier with the checkpoint key and opts.
func (e *truncEnv) verifyOpts(opts auditverify.Options) *auditverify.Result {
	e.t.Helper()
	opts.CheckpointKey = fixedCheckpointKey
	r, err := auditverify.Verify(e.ctx, e.open(), opts)
	require.NoError(e.t, err)
	return r
}

// anchorDirOf publishes b into a fresh anchor directory, as the server's
// checkpoint publication does, and reads it back for --anchor-dir.
func anchorDirOf(t *testing.T, b *auditverify.ExternalAnchorBundle) *auditverify.AnchorDir {
	t.Helper()
	dir := t.TempDir()
	_, err := auditverify.PublishAnchorFile(dir, b)
	require.NoError(t, err)
	d, err := auditverify.ReadAnchorDir(dir)
	require.NoError(t, err)
	return d
}

func requireNoSignedTrace(t *testing.T, r *auditverify.Result) {
	t.Helper()
	require.Equal(t, auditverify.VerdictIndeterminate, r.Verdict, "reason: %s", r.Reason)
	require.Equal(t, noSignedTrace, r.ReasonCode, "reason: %s", r.Reason)
	require.Equal(t, 2, r.ExitCode())
	for _, s := range []string{"--anchor-dir", "--anchor ", "no signed checkpoint, no audit high-water mark"} {
		require.Contains(t, r.Reason, s)
	}
	require.NotContains(t, strings.Join(r.NotProven, "\n"), dbOnlyClaim)
}

// requireAnchorsCatch: the same store is BROKEN against the anchor bundle and
// against an anchor directory holding it.
func (e *truncEnv) requireAnchorsCatch(b *auditverify.ExternalAnchorBundle) {
	e.t.Helper()
	r := e.verifyOpts(auditverify.Options{ExternalAnchor: b})
	require.Equal(e.t, auditverify.VerdictBroken, r.Verdict, "--anchor: %s", r.Reason)
	r = e.verifyOpts(auditverify.Options{AnchorDirs: []*auditverify.AnchorDir{anchorDirOf(e.t, b)}})
	require.Equal(e.t, auditverify.VerdictBroken, r.Verdict, "--anchor-dir: %s", r.Reason)
}

// A26: cut the tail, wipe, recompute.
func TestNoSignedTrace_A26_TruncatedAndRechained(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		anchor := e.anchorBundle()
		e.exec(cutLastN)
		e.wipeSignedTraceAndRechain(nil, nil)

		requireNoSignedTrace(t, e.verify(fixedCheckpointKey, nil))
		e.requireAnchorsCatch(anchor)
	})
}

// S7 / O04: rewrite a certified row at full length, wipe, recompute.
func TestNoSignedTrace_S7_CertifiedRowRewrittenAndRechained(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		anchor := e.anchorBundle()
		e.exec("UPDATE audit_events SET description = ? WHERE id = 3", "rewritten")
		e.wipeSignedTraceAndRechain(nil, nil)

		r := e.verify(fixedCheckpointKey, nil)
		requireNoSignedTrace(t, r)
		require.Equal(t, int64(20), r.ChainedEvents, "full length: only the marker is gone")
		e.requireAnchorsCatch(anchor)
	})
}

// S6: a store the verifier already reports BROKEN is laundered by the same wipe.
func TestNoSignedTrace_S6_BrokenStoreLaundered(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		anchor := e.anchorBundle()
		e.exec("UPDATE audit_events SET description = ? WHERE id = 3", "tampered")
		require.Equal(t, auditverify.VerdictBroken, e.verify(fixedCheckpointKey, nil).Verdict, "test bug: the store must start BROKEN")
		e.wipeSignedTraceAndRechain(nil, nil)

		requireNoSignedTrace(t, e.verify(fixedCheckpointKey, nil))
		e.requireAnchorsCatch(anchor)
	})
}

// S4: a SEALED store (accepted loss of row 4) with the seals row and the seal
// event erased as well.
func TestNoSignedTrace_S4_SealedStoreLaundered(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.log(12, time.Hour)
		_, _, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		anchor := e.anchorBundle()
		e.exec("DELETE FROM audit_events WHERE id = 4")
		plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{
			BrokenIDs: []uint{5}, Operator: "ops", OSUser: "keyorix", Reason: "INC-11", Evidence: sealDiffEvidence,
		})
		require.NoError(t, err)
		_, err = e.core.AcceptAuditLoss(e.ctx, plan)
		require.NoError(t, err)
		require.Equal(t, auditverify.VerdictSealed, e.verify(fixedCheckpointKey, nil).Verdict, "test bug: the store must start SEALED")
		e.wipeSignedTraceAndRechain([]string{"audit_seals"}, []string{"system.audit_loss_accepted"})

		requireNoSignedTrace(t, e.verify(fixedCheckpointKey, nil))
		e.requireAnchorsCatch(anchor)
	})
}

// A genuinely fresh install: nothing logged yet, or the server's first tick has
// run (checkpoint, high-water mark, state row and marker written).
func TestNoSignedTrace_FreshInstallStaysValid(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "empty trail: %s", r.Reason)

		e.core.SetAuditIncrementalVerification(time.Minute, 4)
		e.log(2, time.Minute)
		_, _, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		e.log(1, 0)
		r = e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "after the first tick: %s", r.Reason)
		require.Empty(t, r.ReasonCode)
		assert.Contains(t, strings.Join(r.NotProven, "\n"), dbOnlyClaim)
	})
}

// A healthy long-running install, uncertified tail included, stays VALID; and
// any one surviving signed record is enough (the rule asks for a trace, the
// existing checks judge it).
func TestNoSignedTrace_HealthyInstallStaysValid(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		e.log(5, 0)
		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		assert.Contains(t, strings.Join(r.NotProven, "\n"), dbOnlyClaim)

		// Checkpoint rows and high-water gone, the state row still signs the trail.
		e.eraseAllCheckpoints()
		e.eraseHighWater()
		r = e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		require.Empty(t, r.ReasonCode)

		// Without the key the rule does not apply (that run says it has no key).
		r = e.verify(nil, nil)
		require.NotEqual(t, noSignedTrace, r.ReasonCode)
	})
}

// A garbled high-water row is not a signed trace: presence is not authentication.
func TestNoSignedTrace_UnauthenticatedHighWaterIsNotATrace(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.exec(cutLastN)
		e.eraseAllCheckpoints()
		e.exec("UPDATE system_metadata SET value = ? WHERE key = 'audit_checkpoint_highwater'", "garbage")
		r := e.verify(fixedCheckpointKey, nil)
		require.NotEqual(t, auditverify.VerdictValid, r.Verdict, r.Reason)
	})
}

// REVFIX-5381-1 F1: the forger keeps the genuine high-water mark (a signed
// count, its head now rewritten), erases the checkpoints, state row and marker,
// rewrites a certified row, regrows the count past the floor and recomputes the
// chain. A mark whose signed head no longer matches is a floor, not a trace.
func TestNoSignedTrace_HighWaterKeptRewriteNotValid(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		anchor := e.anchorBundle()
		e.exec("UPDATE audit_events SET description = ? WHERE id = 3", "rewritten")
		e.eraseAllCheckpoints()
		e.eraseStateRow()
		e.exec("DELETE FROM audit_events WHERE event_type = ?", "system.audit_verification_state_initialized")
		e.log(2, 0) // keep the count at or above the high-water floor
		rechainFrom(t, e.db, 1)

		requireNoSignedTrace(t, e.verify(fixedCheckpointKey, nil))
		e.requireAnchorsCatch(anchor)
	})
}

// REVFIX-5381-1 F2: the forger puts back the authentic state row the server
// wrote on the empty trail (it pins no head), erases the checkpoints and the
// high-water mark, rewrites a certified row and recomputes the chain. A state
// row that certifies no head is not a trace.
func TestNoSignedTrace_ReplayedUnpinnedStateRowNotValid(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.core.SetAuditIncrementalVerification(time.Minute, 4)
		_, err := e.core.RunAuditVerificationTick(e.ctx)
		require.NoError(t, err)
		var early string
		require.NoError(t, e.db.Raw("SELECT value FROM system_metadata WHERE key = 'audit_verification_state'").Scan(&early).Error)
		require.NotEmpty(t, early, "no state row on the empty trail")
		for range 2 {
			e.log(10, time.Hour)
			_, err = e.core.RunAuditVerificationTick(e.ctx)
			require.NoError(t, err)
		}
		anchor := e.anchorBundle()
		e.exec("UPDATE audit_events SET description = ? WHERE id = 3", "rewritten")
		e.eraseAllCheckpoints()
		e.eraseHighWater()
		e.exec("UPDATE system_metadata SET value = ? WHERE key = 'audit_verification_state'", early)
		rechainFrom(t, e.db, 1)

		requireNoSignedTrace(t, e.verify(fixedCheckpointKey, nil))
		e.requireAnchorsCatch(anchor)
	})
}
