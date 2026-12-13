package auditverify_test

// AUDIT-TRUNCATE-PROOF-NOV-1: does the signed checkpoint machinery catch a DB-only
// actor who deletes the tail of the audit trail, and what exactly does it say?
// Every case is written through the real core/store path (the server's own
// writer, checkpoint scheduler entry points and incremental verifier), then cut
// with raw SQL the way an actor with database access would, and verified by this
// package. Each case runs on a real SQLite file and, when KEYORIX_TEST_PG_DSN is
// set, on Postgres, and asserts the verdict AND a fragment of the message (the
// "class"), so a reworded message cannot turn "detected" into "VALID" unnoticed.
//
// The cases that verify VALID are characterisation tests of a documented limit
// (see "What this run does NOT prove" in the report and docs/security/threat-models/
// audit-chain.md), not defects of this package: they pin what an attacker who erases
// every signed trace can still do, and that an off-host --anchor closes it.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// Message classes. Each is a substring of the message the verifier prints today;
// a case fails if the verdict or the class changes.
const (
	classHighWaterTruncation = "truncated below the certified high-water mark"
	classStateHeadGone       = "chain ends at #"
	classStateRowMissing     = "verification state row is missing"
	classExternalAnchor      = "truncated below an externally-held anchor"
	classNoKeySuppliedLimit  = "no checkpoint signing key was supplied: tail-truncation and genesis re-seed are not detected"
	classAllSignedStateGone  = "a tail truncation that also deleted every checkpoint row, the high-water mark and the verification state looks exactly like a deployment that never wrote a checkpoint"
)

// truncEnv is one backend's fixture, reduced to what the truncation cases need.
type truncEnv struct {
	t       *testing.T
	ctx     context.Context
	backend string
	db      *gorm.DB
	local   *store.LocalStorage
	core    *core.KeyorixCore
	open    func() *auditverify.DB
	log     func(n int, age time.Duration)
}

func (e *truncEnv) exec(sql string, args ...any) {
	e.t.Helper()
	require.NoError(e.t, e.db.Exec(sql, args...).Error)
}

func (e *truncEnv) count(sql string) int64 {
	e.t.Helper()
	var n int64
	require.NoError(e.t, e.db.Raw(sql).Scan(&n).Error)
	return n
}

// verify is the offline verdict with the checkpoint key (and optionally an anchor).
func (e *truncEnv) verify(key []byte, anchor *auditverify.ExternalAnchorBundle) *auditverify.Result {
	e.t.Helper()
	r, err := auditverify.Verify(e.ctx, e.open(), auditverify.Options{CheckpointKey: key, ExternalAnchor: anchor})
	require.NoError(e.t, err)
	return r
}

// serverStatus is what a freshly started server answers to `keyorix audit verify`
// (the incremental report), with no in-memory state carried over from the writer.
func (e *truncEnv) serverStatus() *core.AuditVerifyReport {
	e.t.Helper()
	c := core.NewKeyorixCore(e.local)
	c.SetAuditCheckpointKey(fixedCheckpointKey, "v1")
	c.SetAuditIncrementalVerification(time.Minute, 4)
	r, err := c.AuditVerificationStatus(e.ctx)
	require.NoError(e.t, err)
	return r
}

// anchorBundle captures the newest checkpoint the way `admin audit
// export-checkpoint` would, to be held off the host.
func (e *truncEnv) anchorBundle() *auditverify.ExternalAnchorBundle {
	e.t.Helper()
	db := e.open()
	cp, err := db.LatestCheckpoint(e.ctx)
	require.NoError(e.t, err)
	require.NotNil(e.t, cp, "test bug: no checkpoint to capture")
	raw, err := json.Marshal(struct {
		ChainedEvents int64  `json:"chained_events"`
		HeadID        uint64 `json:"head_id"`
		HeadHash      string `json:"head_hash"`
		KeyVersion    string `json:"key_version"`
		Signature     string `json:"signature"`
	}{cp.ChainedEvents, cp.HeadID, cp.HeadHash, cp.KeyVersion, cp.Signature})
	require.NoError(e.t, err)
	b, err := auditverify.ParseExternalAnchorBundle(raw)
	require.NoError(e.t, err)
	return b
}

// plainChain: 10 events, checkpoint, 10 more events, checkpoint (two signed
// checkpoints certifying 10 and 20, high-water 20), written by the plain
// WriteAuditCheckpoint path.
func (e *truncEnv) plainChain() {
	e.t.Helper()
	e.log(10, time.Hour)
	_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(e.t, err)
	require.True(e.t, written)
	e.log(10, time.Hour)
	cp, written, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(e.t, err)
	require.True(e.t, written)
	require.Equal(e.t, int64(20), cp.ChainedEvents)
}

// incrementalChain is the same shape written the way the server's checkpoint tick
// writes it, with incremental verification on: a signed audit_verification_state
// row and its in-chain marker event exist (marker is event #11).
func (e *truncEnv) incrementalChain() {
	e.t.Helper()
	e.core.SetAuditIncrementalVerification(time.Minute, 4)
	e.log(10, time.Hour)
	_, _, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
	require.NoError(e.t, err)
	e.log(10, time.Hour)
	_, _, err = e.core.WriteAuditCheckpointIncremental(e.ctx)
	require.NoError(e.t, err)
	require.Equal(e.t, int64(1), e.count("SELECT COUNT(*) FROM system_metadata WHERE key = 'audit_verification_state'"), "test bug: no verification state row")
}

const cutLastN = "DELETE FROM audit_events WHERE id > (SELECT MAX(id) FROM audit_events) - 5"

func (e *truncEnv) eraseNewestCheckpoint() {
	e.exec("DELETE FROM audit_checkpoints WHERE id = (SELECT MAX(id) FROM audit_checkpoints)")
}
func (e *truncEnv) eraseAllCheckpoints() { e.exec("DELETE FROM audit_checkpoints") }
func (e *truncEnv) eraseHighWater() {
	e.exec("DELETE FROM system_metadata WHERE key = 'audit_checkpoint_highwater'")
}
func (e *truncEnv) eraseStateRow() {
	e.exec("DELETE FROM system_metadata WHERE key = 'audit_verification_state'")
}

var truncBackends = []struct {
	name string
	mk   func(t *testing.T) *truncEnv
}{
	{"sqlite", func(t *testing.T) *truncEnv {
		f := newDiffFixture(t)
		return &truncEnv{t: t, ctx: f.ctx, backend: "sqlite", db: f.db, local: f.local, core: f.core, open: f.openIndependent, log: f.logEvents}
	}},
	{"postgres", func(t *testing.T) *truncEnv {
		f := newPGFixture(t) // skips without KEYORIX_TEST_PG_DSN
		return &truncEnv{t: t, ctx: f.ctx, backend: "postgres", db: f.db, local: f.local, core: f.core, open: f.openIndependent, log: f.logEvents}
	}},
}

// onEachBackend runs fn once per backend as parallel subtests.
func onEachBackend(t *testing.T, fn func(t *testing.T, e *truncEnv)) {
	t.Helper()
	for _, b := range truncBackends {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			fn(t, b.mk(t))
		})
	}
}

func requireBroken(t *testing.T, r *auditverify.Result, class string) {
	t.Helper()
	require.Equal(t, auditverify.VerdictBroken, r.Verdict, "reason: %s", r.Reason)
	require.Contains(t, r.Reason, class)
}

// requireNotProven asserts the report's "what this run does NOT prove" section
// carries a line containing fragment.
func requireNotProven(t *testing.T, r *auditverify.Result, fragment string) {
	t.Helper()
	for _, line := range r.NotProven {
		if strings.Contains(line, fragment) {
			return
		}
	}
	require.Failf(t, "limit not stated", "no not_proven line contains %q; got %q", fragment, r.NotProven)
}

// Case 1: the last N rows deleted, every checkpoint row and the high-water mark
// intact. Detected, with the high-water mark's message (it is compared before the
// checkpoint's own count).
func TestTruncationProof_Case1_TailRows_Detected(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.exec(cutLastN)

		requireBroken(t, e.verify(fixedCheckpointKey, nil), classHighWaterTruncation)

		// The server's own online verdict agrees (it is the oracle behind
		// `keyorix audit verify`'s "checked against a signed in-DB checkpoint").
		v, err := e.core.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.False(t, v.Valid, "online verdict must not be VALID")
		require.Contains(t, v.Reason, "truncat")
	})
}

// Without the key the same cut verifies VALID: ADR-029's documented bare re-walk
// limit, and the report must say so rather than imply the chain is whole.
func TestTruncationProof_Case1_NoKey_ValidButStatesTheLimit(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.exec(cutLastN)

		r, err := auditverify.Verify(e.ctx, e.open(), auditverify.Options{})
		require.NoError(t, err)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "reason: %s", r.Reason)
		requireNotProven(t, r, classNoKeySuppliedLimit)
	})
}

// Case 2: the attacker also deletes the NEWEST checkpoint row. The older
// checkpoint and the high-water mark (which holds the newest certified length)
// still catch it.
func TestTruncationProof_Case2_TailRowsAndNewestCheckpoint_Detected(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.exec(cutLastN)
		e.eraseNewestCheckpoint()
		require.Equal(t, int64(1), e.count("SELECT COUNT(*) FROM audit_checkpoints"), "test bug: exactly the older checkpoint should remain")

		requireBroken(t, e.verify(fixedCheckpointKey, nil), classHighWaterTruncation)
		v, err := e.core.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.False(t, v.Valid)
	})
}

// Case 3: the attacker deletes ALL checkpoint rows. The high-water mark in
// system_metadata (signed, same key) still holds the certified length.
func TestTruncationProof_Case3_TailRowsAndAllCheckpoints_Detected(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.exec(cutLastN)
		e.eraseAllCheckpoints()

		requireBroken(t, e.verify(fixedCheckpointKey, nil), classHighWaterTruncation)
		v, err := e.core.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.False(t, v.Valid)
	})
}

// Case 4 (plain writer, no incremental state): the attacker also deletes the
// high-water mark. Nothing signed is left to compare, so the cut cannot be shown
// on the box; with the key it is INDETERMINATE (no_signed_trace, SEC-1), never
// VALID, since it "looks exactly like a deployment that never wrote a
// checkpoint". The off-host --anchor remedy stays proven.
func TestTruncationProof_Case4_AllSignedStateErased_PlainWriter_LimitAndAnchor(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		anchor := e.anchorBundle() // exported earlier, held off the host
		e.exec(cutLastN)
		e.eraseAllCheckpoints()
		e.eraseHighWater()

		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictIndeterminate, r.Verdict, "reason: %s", r.Reason)
		require.Equal(t, auditverify.ReasonCodeNoSignedTrace, r.ReasonCode)
		requireNotProven(t, r, classAllSignedStateGone)

		requireBroken(t, e.verify(fixedCheckpointKey, anchor), classExternalAnchor)
	})
}

// Case 4 on the writer the server actually runs (incremental verification: a
// signed verification-state row plus an in-chain marker). The cut past the marker
// with every checkpoint row and the high-water mark erased is still caught, by the
// state row.
func TestTruncationProof_Case4_AllCheckpointsAndHighWaterErased_StateRowCatches(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		e.exec(cutLastN)
		e.eraseAllCheckpoints()
		e.eraseHighWater()

		requireBroken(t, e.verify(fixedCheckpointKey, nil), classStateHeadGone)
		st := e.serverStatus()
		require.Equal(t, core.AuditVerifyStatusBroken, st.Status, "server status: %s", st.Reason)
	})
}

// Case 5: the verification-state row is deleted too. The marker event that is
// still in the chain proves the row existed, so the deletion itself is the alarm.
func TestTruncationProof_Case5_StateRowAlsoErased_MarkerCatches(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		e.exec(cutLastN)
		e.eraseAllCheckpoints()
		e.eraseHighWater()
		e.eraseStateRow()

		requireBroken(t, e.verify(fixedCheckpointKey, nil), classStateRowMissing)
		st := e.serverStatus()
		require.Equal(t, core.AuditVerifyStatusBroken, st.Status, "server status: %s", st.Reason)
	})
}

// Case 6: the attacker cuts back PAST the marker event (so the marker is gone too)
// and erases every signed trace. Nothing on the box can tell this from an install
// that never checkpointed: the offline verifier with the key says INDETERMINATE
// (no_signed_trace, SEC-1) rather than VALID; the server's own status cannot see it.
// An --anchor held off the host still catches it. This is the residual limit; it is
// the reason the docs say "caught on the box" only while the signed state survives.
func TestTruncationProof_Case6_CutBelowMarkerAndAllSignedStateErased_LimitAndAnchor(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.incrementalChain()
		anchor := e.anchorBundle()
		e.exec("DELETE FROM audit_events WHERE id > 10") // marker is #11
		e.eraseAllCheckpoints()
		e.eraseHighWater()
		e.eraseStateRow()

		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictIndeterminate, r.Verdict, "reason: %s", r.Reason)
		require.Equal(t, auditverify.ReasonCodeNoSignedTrace, r.ReasonCode)
		require.Equal(t, int64(10), r.ChainedEvents)
		requireNotProven(t, r, classAllSignedStateGone)
		st := e.serverStatus()
		require.NotEqual(t, core.AuditVerifyStatusBroken, st.Status, "the server cannot see this cut either; if it can now, tighten this test and the docs: %s", st.Reason)

		requireBroken(t, e.verify(fixedCheckpointKey, anchor), classExternalAnchor)
	})
}

// The server keeps running after the cut and appends new rows (the live run did:
// the head moved 98 -> 107 after restart). Once more than N rows have been
// re-appended the row COUNT is back above the certified one, so only the head
// check can still fail. It must: neither backend reuses the cut ids, so the
// certified head row stays missing.
func TestTruncationProof_Case1_ServerResumesAppending_StillDetected(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.exec(cutLastN)
		e.log(8, 0)
		require.Greater(t, e.count("SELECT COUNT(*) FROM audit_events"), int64(20), "test bug: the count must be back above the certified 20")

		requireBroken(t, e.verify(fixedCheckpointKey, nil), "is missing (tail-truncation or genesis re-seed)")
	})
}

// Boundary of the claim: rows appended AFTER the newest checkpoint (and, with
// incremental verification, after the newest verification tick) are not yet
// certified by anything, so cutting only those is not detectable on the box. The
// docs must not say a checkpoint protects rows it has not yet signed.
func TestTruncationProof_RowsAfterNewestCheckpoint_NotCoveredUntilNextCheckpoint(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.log(5, 0) // uncheckpointed tail
		e.exec(cutLastN)

		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "characterisation of a documented window changed; reason: %s", r.Reason)

		// One checkpoint later the same cut is detected.
		e.plainChain2()
		e.exec(cutLastN)
		requireBroken(t, e.verify(fixedCheckpointKey, nil), classHighWaterTruncation)
	})
}

// plainChain2 appends 5 events and checkpoints them (continuing plainChain).
func (e *truncEnv) plainChain2() {
	e.t.Helper()
	e.log(5, 0)
	_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(e.t, err)
	require.True(e.t, written)
}
