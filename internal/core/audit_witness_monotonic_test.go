// audit_witness_monotonic_test.go — the running server never lowers the host's
// high-water witness file (129-C11). The witness exists only on SQLite
// installs, and the attack is a copy of the database file put back, so these
// tests run on a real SQLite file that is copied and reopened.
package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// witnessHost is a SQLite deployment on disk with its witness file beside the
// database, as wire_audit.go sets it up.
type witnessHost struct {
	dbPath, w string
	clk       *incrClock
	db        *gorm.DB
	c         *KeyorixCore
}

func newWitnessHost(t *testing.T) *witnessHost {
	t.Helper()
	dir := t.TempDir()
	_, _, fixed := newReanchorTestCore(t)
	h := &witnessHost{dbPath: filepath.Join(dir, "secrets.db"), w: filepath.Join(dir, ".audit-highwater-witness"), clk: &incrClock{t: fixed}}
	h.open(t, true)
	return h
}

// open (re)starts the server on the database file: a new connection and a new
// core, incremental as the scheduler runs it or on the full-walk path.
func (h *witnessHost) open(t *testing.T, incremental bool) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(h.dbPath), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{},
	))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	h.db = db
	h.c = withWitness(restartCore(t, store.NewLocalStorage(db), h.clk, incremental), h.w)
}

// close stops the server: its connection is closed, so the file can be swapped.
func (h *witnessHost) close(t *testing.T) {
	t.Helper()
	sqlDB, err := h.db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())
}

// snapshot copies the database file as it is now (a backup, or a copy an
// attacker keeps).
func (h *witnessHost) snapshot(t *testing.T) string {
	t.Helper()
	p := filepath.Join(filepath.Dir(h.dbPath), "old-copy.db")
	require.NoError(t, h.db.Exec("VACUUM INTO ?", p).Error)
	return p
}

// rollBack stops the server, puts the copy back over the database file and
// starts the server again.
func (h *witnessHost) rollBack(t *testing.T, copyPath string, incremental bool) {
	t.Helper()
	h.close(t)
	require.NoError(t, os.Rename(copyPath, h.dbPath))
	h.open(t, incremental)
}

// tick is one scheduler tick after a day of n events of type eventType.
func (h *witnessHost) tick(t *testing.T, eventType string, n int) error {
	t.Helper()
	h.clk.advance()
	for range n {
		logChainedEvent(t, h.c, eventType, h.clk.t)
	}
	_, err := h.c.RunAuditVerificationTick(context.Background())
	return err
}

// witnessCount is the event count the witness file certifies.
func witnessCount(t *testing.T, w string) int64 {
	t.Helper()
	cp, _, _, ok := parseAuditHighWaterSealed(readWitnessFile(t, w))
	require.True(t, ok, "the witness parses")
	return cp.ChainedEvents
}

// certifyAndCopy certifies 11 events, copies the database, then certifies
// three more days of activity: the witness then certifies 14 events and the
// copy only 11.
func certifyAndCopy(t *testing.T, h *witnessHost) (copyPath, witness string) {
	t.Helper()
	launderCertify(t, h.c, h.clk)
	require.Equal(t, int64(11), witnessCount(t, h.w))
	copyPath = h.snapshot(t)
	for range 3 {
		require.NoError(t, h.tick(t, "secret.read", 1))
	}
	require.Equal(t, int64(14), witnessCount(t, h.w))
	return copyPath, readWitnessFile(t, h.w)
}

// assertWitnessRefusalRecorded: the witness is untouched and the refusal is a
// sticky verification failure, with its in-chain event.
func assertWitnessRefusalRecorded(t *testing.T, h *witnessHost, witness string) {
	t.Helper()
	ctx := context.Background()
	assert.Equal(t, witness, readWitnessFile(t, h.w), "the witness is not lowered")
	st, reason, err := h.c.loadAuditVerifyStateUnobserved(ctx)
	require.NoError(t, err)
	require.Empty(t, reason)
	require.NotNil(t, st.Failure, "the refusal is recorded as a verification failure")
	assert.Equal(t, "witness", st.Failure.Source)
	assert.Contains(t, st.Failure.Reason, "older copy")
	var n int64
	require.NoError(t, h.db.Model(&models.AuditEvent{}).Where("event_type = ?", "system.audit_chain_verification_failed").Count(&n).Error)
	assert.Positive(t, n, "the failure is in the audit trail")
}

// R5: the copy is put back and the server keeps running. The next checkpoint
// must not write the copy's lower mark over the witness, and the status reads
// broken.
func TestAuditWitness_FileCopyRollbackIsNotMirrored(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	copyPath, witness := certifyAndCopy(t, h)
	h.rollBack(t, copyPath, true)
	require.NoError(t, h.tick(t, "secret.read", 1), "the copy is self-consistent: the checkpoint is written")

	assertWitnessRefusalRecorded(t, h, witness)
	r := incrVerify(t, h.c)
	assert.Equal(t, AuditVerifyStatusBroken, r.Status)
	assert.Contains(t, r.NotProvenReason+r.Reason, "witness")

	// Later ticks refuse while the failure stands, and never lower the witness.
	for range 3 {
		if err := h.tick(t, "secret.read", 1); err != nil {
			require.ErrorIs(t, err, ErrAuditCheckpointRefused)
		}
	}
	assert.Equal(t, witness, readWitnessFile(t, h.w))
}

// R6: the rolled-back chain grows past the count the witness certifies before
// the first checkpoint. A count compare passes; the witness's head row now
// carries another event (SQLite reuses the ids the copy lacks).
func TestAuditWitness_RollbackThatGrewPastTheWitnessIsNotMirrored(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	copyPath, witness := certifyAndCopy(t, h)
	h.rollBack(t, copyPath, true)
	require.NoError(t, h.tick(t, "secret.write", 6), "17 events, more than the 14 the witness certifies")

	assertWitnessRefusalRecorded(t, h, witness)
	assert.Equal(t, AuditVerifyStatusBroken, incrVerify(t, h.c).Status)
}

// The full-walk checkpoint path (no scheduler) refuses and records the same way.
func TestAuditWitness_FullPathRollbackIsNotMirrored(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	copyPath, witness := certifyAndCopy(t, h)
	h.rollBack(t, copyPath, false)
	h.clk.advance()
	logChainedEvent(t, h.c, "secret.read", h.clk.t)
	_, _, err := h.c.WriteAuditCheckpoint(context.Background())
	require.NoError(t, err)

	assertWitnessRefusalRecorded(t, h, witness)
}

// Normal growth still raises the witness to the database's mark, and records
// nothing.
func TestAuditWitness_NormalGrowthRaisesTheWitness(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	launderCertify(t, h.c, h.clk)
	for i := range 3 {
		require.NoError(t, h.tick(t, "secret.read", 2))
		assert.Equal(t, int64(13+2*i), witnessCount(t, h.w))
		mark, ok, err := h.c.storage.GetSystemMetadata(context.Background(), auditHighWaterKey)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, mark, readWitnessFile(t, h.w), "the witness mirrors the database mark")
	}
	st, _, err := h.c.loadAuditVerifyStateUnobserved(context.Background())
	require.NoError(t, err)
	assert.Nil(t, st.Failure)
	assert.Equal(t, AuditVerifyStatusValid, incrVerify(t, h.c).Status)
}

// A missing witness is written, and one that does not parse is replaced, as
// before this check: neither is a refusal.
func TestAuditWitness_MissingOrGarbledWitnessIsReplaced(t *testing.T) {
	for name, plant := range map[string]func(w string) error{
		"missing": os.Remove,
		"garbled": func(w string) error { return os.WriteFile(w, []byte("not a mark"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newWitnessHost(t)
			launderCertify(t, h.c, h.clk)
			require.NoError(t, plant(h.w))
			require.NoError(t, h.tick(t, "secret.read", 1))
			mark, ok, err := h.c.storage.GetSystemMetadata(context.Background(), auditHighWaterKey)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, mark, readWitnessFile(t, h.w))
			st, _, err := h.c.loadAuditVerifyStateUnobserved(context.Background())
			require.NoError(t, err)
			assert.Nil(t, st.Failure)
		})
	}
}

// A write that died before its rename leaves only a temp file beside the
// witness: it is never read as the witness, the witness keeps the higher mark
// after a rollback, and the next normal write replaces it whole.
func TestAuditWitness_CrashedWriteNeverLeavesALowerValue(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	copyPath, witness := certifyAndCopy(t, h)
	// A crashed write of a lower mark: half the value, never renamed.
	stale := h.w + ".tmp-crashed"
	require.NoError(t, os.WriteFile(stale, []byte(witness[:len(witness)/2]), 0o600))
	h.rollBack(t, copyPath, true)
	require.NoError(t, h.tick(t, "secret.read", 1))
	assertWitnessRefusalRecorded(t, h, witness)
	info, err := os.Stat(h.w)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// The accept-loss re-seal checks the witness again right before it writes:
// one that became higher since the earlier check (here planted at the
// "checkpoint" step) is not overwritten.
func TestAuditSeal_ResealRechecksWitnessBeforeWrite(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		w := filepath.Join(t.TempDir(), ".audit-highwater-witness")
		withWitness(e.c, w)
		fcCertify(t, e)
		plan, err := e.c.PlanAuditLossAcceptance(ctx, sealReq(sealDeleteRow(t, e, e.c, 3)))
		require.NoError(t, err)
		cp, _, sig, ok := parseAuditHighWaterSealed(readWitnessFile(t, w))
		require.True(t, ok)
		// Written after more accepted losses than this one.
		planted := auditHighWaterValueSealed(cp, auditSealBinding{N: 6, Digest: "later-seal-list"}, sig)
		e.c.auditSealHook = func(s string) error {
			if s == "checkpoint" {
				return writeFileAtomic0600(w, []byte(planted))
			}
			return nil
		}
		_, err = e.c.AcceptAuditLoss(ctx, plan)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "accept-loss")
		assert.Contains(t, err.Error(), "witness")
		assert.Equal(t, planted, readWitnessFile(t, w), "the witness is not lowered")
	})
}
