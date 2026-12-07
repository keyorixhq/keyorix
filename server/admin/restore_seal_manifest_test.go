package admin

// #5200: after `admin audit accept-loss` has sealed a loss, `admin restore`
// gives the archive's high-water mark the seal binding its signature was made
// under (read from the archive's own seal records), for the rollback
// comparison and for the witness the restore writes. Driven through the real
// path: a real encrypted source, a real seal (PlanAuditLossAcceptance +
// AcceptAuditLoss), a real `admin backup`, the real `admin restore` RunE into
// a separate target, on SQLite and on PostgreSQL (KEYORIX_TEST_PG_DSN).
//
// Not t.Parallel(): package-level cobra flag vars and chdir (raEnv).

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

const sealTestHighWaterKey = "audit_checkpoint_highwater"

// rawDB opens a database of the pair (source or target) directly.
func (e *raEnv) rawDB(t *testing.T, cfgPath string) *gorm.DB {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	if e.backend == "postgres" {
		return pgAdminRawOpen(t, cfg.Storage.Database.DSN)
	}
	db, err := gorm.Open(sqlite.Open(cfg.Storage.Database.Path), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if s, e := db.DB(); e == nil {
			_ = s.Close()
		}
	})
	return db
}

// sealLoss checkpoints 10 events, deletes row 4 and accepts the loss the way
// `admin audit accept-loss --confirm` does. It returns the source's sealed
// high-water value.
func (e *raEnv) sealLoss(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	e.events(t, 10)
	require.Equal(t, int64(10), e.checkpoint(t).ChainedEvents)
	require.NoError(t, e.rawDB(t, e.srcCfgPath).Exec("DELETE FROM audit_events WHERE id = 4").Error)
	plan, err := e.c.PlanAuditLossAcceptance(ctx, core.AuditLossRequest{BrokenIDs: []uint{5}, Operator: "ops-oncall", Reason: "INC-5200",
		Evidence: strings.Repeat("ab", 32)})
	require.NoError(t, err)
	_, err = e.c.AcceptAuditLoss(ctx, plan)
	require.NoError(t, err)
	hw := e.sourceHighWater(t)
	cp, _, ok := auditverify.ParseHighWater(hw)
	require.True(t, ok)
	require.Equal(t, 1, cp.Seals, "precondition: the source's mark is sealed")
	return hw
}

func (e *raEnv) sourceHighWater(t *testing.T) string {
	t.Helper()
	v, found, err := e.st.GetSystemMetadata(context.Background(), sealTestHighWaterKey)
	require.NoError(t, err)
	require.True(t, found)
	return v
}

// setSourceHighWater replaces the source's mark (what `admin backup` copies
// into the manifest) with cp signed under key.
func (e *raEnv) setSourceHighWater(t *testing.T, cp *auditverify.Checkpoint, key []byte) {
	t.Helper()
	require.NoError(t, e.st.SetSystemMetadata(context.Background(), sealTestHighWaterKey,
		auditverify.EncodeHighWater(cp, auditverify.SignCheckpoint(cp, key))))
}

// hostWitness writes encoded as the target's witness, as the server running
// on this host keeps it.
func (e *raEnv) hostWitness(t *testing.T, encoded string) {
	t.Helper()
	_, err := auditverify.WriteWitnessIfHigher(e.witnessPath(), encoded)
	require.NoError(t, err)
}

func (e *raEnv) readWitness(t *testing.T) *auditverify.Checkpoint {
	t.Helper()
	cp, _, found, err := auditverify.ReadWitness(e.witnessPath())
	require.NoError(t, err)
	require.True(t, found, "the restore writes the witness")
	return cp
}

// verifyRestored runs the offline verifier over the restored target.
func (e *raEnv) verifyRestored(t *testing.T) *auditverify.Result {
	t.Helper()
	var db *auditverify.DB
	var err error
	if e.backend == "postgres" {
		db, err = auditverify.OpenPostgres(e.dstDSN)
	} else {
		db, err = auditverify.OpenSQLiteReadOnly(e.dbPath)
	}
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	r, err := auditverify.Verify(context.Background(), db, auditverify.Options{CheckpointKey: e.ckptKey})
	require.NoError(t, err)
	return r
}

func (e *raEnv) restoredEvents(t *testing.T, eventType string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, e.rawDB(t, e.dstCfgPath).Raw("SELECT count(*) FROM audit_events WHERE event_type = ?", eventType).Scan(&n).Error)
	return n
}

// The red case of #5200: the host's witness is the sealed mark, the backup is
// taken after the seal, and the restore is accepted without --allow-rollback;
// the verifier then reads SEALED and the trail holds no rollback override.
func TestAdminRestore_SealedHost_PostSealBackupRestores(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		hw := e.sealLoss(t)
		archive := e.backup(t)
		e.hostWitness(t, hw)

		out, err := e.restore(t, archive)
		require.NoError(t, err, "a sealed host restores its own post-seal backup; output:\n%s", out)
		assert.NotContains(t, out, "--allow-rollback is in effect")

		w := e.readWitness(t)
		assert.Equal(t, 1, w.Seals, "the witness stays sealed")
		r := e.verifyRestored(t)
		assert.Equal(t, auditverify.VerdictSealed, r.Verdict, r.Reason)
		assert.Zero(t, e.restoredEvents(t, "admin.restore_rollback_override"), "no rollback was overridden")
	})
}

// A post-seal backup restored on a host with no witness yet writes a sealed
// witness: the mark the restore leaves is the one the archive's signature was
// made under, so a later pre-seal archive is refused on that host.
func TestAdminRestore_PostSealBackup_WritesSealedWitness(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		hw := e.sealLoss(t)
		archive := e.backup(t)

		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
		w := e.readWitness(t)
		src, _, ok := auditverify.ParseHighWater(hw)
		require.True(t, ok)
		assert.Equal(t, 1, w.Seals)
		assert.Equal(t, src.SealDigest, w.SealDigest)
		assert.Equal(t, src.ChainedEvents, w.ChainedEvents)
	})
}

// Negative case: a backup taken before the seal is still refused on the
// sealed host, and nothing is restored.
func TestAdminRestore_SealedHost_PreSealBackupRefused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)
		// Seal on the source after the backup: row 4 goes, the loss is accepted.
		require.NoError(t, e.rawDB(t, e.srcCfgPath).Exec("DELETE FROM audit_events WHERE id = 4").Error)
		plan, err := e.c.PlanAuditLossAcceptance(context.Background(), core.AuditLossRequest{BrokenIDs: []uint{5}, Operator: "ops-oncall",
			Reason: "INC-5200", Evidence: strings.Repeat("ab", 32)})
		require.NoError(t, err)
		_, err = e.c.AcceptAuditLoss(context.Background(), plan)
		require.NoError(t, err)
		e.hostWitness(t, e.sourceHighWater(t))

		_, err = e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "the archive's audit trail is under 0 seal(s), this host's under 1")
		e.requireNothingRestored(t)
	})
}

// An unsealed (v1) mark: an archive without seal records restores on an
// unsealed host and leaves a v1 witness, and is refused on a sealed host.
func TestAdminRestore_UnsealedArchive_V1Mark(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)
		hw := e.sourceHighWater(t)
		require.True(t, strings.HasPrefix(hw, "v1"), "precondition: an unsealed source writes a v1 mark")
		e.hostWitness(t, hw)

		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
		assert.Equal(t, 0, e.readWitness(t).Seals)
	})
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)
		e.hostWitness(t, sealedWitness(10))

		_, err := e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "under 0 seal(s), this host's under 1")
		e.requireNothingRestored(t)
	})
}

// No checkpoint in the archive: restores on a fresh host, refused on a sealed
// one.
func TestAdminRestore_ArchiveWithoutCheckpoint(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 3)
		archive := e.backup(t)
		e.hostWitness(t, sealedWitness(3))
		_, err := e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "under 0 seal(s), this host's under 1")
		e.requireNothingRestored(t)

		require.NoError(t, os.Remove(e.witnessPath()))
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
	})
}

// Fail closed: the archive holds a seal but its mark is signed under a seal
// digest the archive does not carry (a mismatched SealDigest). The restore
// refuses even with no witness on the host, and nothing is restored.
func TestAdminRestore_SealedArchive_MismatchedSealDigestRefused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		hw := e.sealLoss(t)
		cp, _, ok := auditverify.ParseHighWater(hw)
		require.True(t, ok)
		cp.SealDigest = strings.Repeat("c", 64)
		e.setSourceHighWater(t, cp, e.ckptKey)
		archive := e.backup(t)

		_, err := e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not authenticate under this archive's checkpoint key")
		e.requireNothingRestored(t)

		restoreAllowRollback = true
		_, err = e.restore(t, archive)
		require.Error(t, err, "--allow-rollback does not pass an archive whose mark does not authenticate")
		e.requireNothingRestored(t)
	})
}

// A sealed archive whose mark is under another key version (signed before a
// KEK rotation) cannot be bound: it is compared as unsealed, so a sealed host
// refuses it, and the output says why.
func TestAdminRestore_SealedArchive_ForeignKeyVersionComparedUnsealed(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		hw := e.sealLoss(t)
		cp, _, ok := auditverify.ParseHighWater(hw)
		require.True(t, ok)
		cp.KeyVersion = "v0"
		e.setSourceHighWater(t, cp, bytes.Repeat([]byte{0x11}, 32))
		archive := e.backup(t)
		e.hostWitness(t, hw)

		out, err := e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "under 0 seal(s), this host's under 1")
		assert.Contains(t, out, "is signed under key version v0")
		e.requireNothingRestored(t)
	})
}

func sealedWitness(events int64) string {
	return auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: events, HeadID: uint64(events), HeadHash: "aa", KeyVersion: "v1",
		Seals: 1, SealDigest: strings.Repeat("d", 64)}, "sig")
}
