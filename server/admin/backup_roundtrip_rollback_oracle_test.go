// backup_roundtrip_rollback_oracle_test.go: the rolled-back-restore oracle of
// FuzzBackupRestoreRoundTrip. The round trip itself only restores into fresh
// directories, where there is nothing to roll back, so an archive that records
// no audit high-water mark passed every one of its oracles.
package admin

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// advanceAndCheckpoint appends n audit events to the source trail, signs a
// checkpoint over them and returns the number of events it certifies. That
// number comes from the checkpoint writer, not from anything the backup reads.
func advanceAndCheckpoint(t *testing.T, w *roundTripWorld, n int) int64 {
	t.Helper()
	ctx := context.Background()
	success := true
	for range n {
		require.NoError(t, w.store.LogAuditEvent(ctx, &models.AuditEvent{
			EventType: "secret.read", Description: "rollback oracle event", Success: &success, EventTime: time.Now().UTC(),
		}))
	}
	cp, written, err := w.core.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written, "test bug: no checkpoint was written over the advanced trail")
	return cp.ChainedEvents
}

// restoreOverHost runs `admin restore` of archivePath over the existing host in
// hostDir with both overwrite flags and WITHOUT --allow-rollback, so that
// rollback protection is the only thing left that may refuse it.
func restoreOverHost(t *testing.T, hostDir, hostCfgPath, archivePath string) (string, error) {
	t.Helper()
	require.NoError(t, os.Chdir(hostDir))
	configPathFlag = hostCfgPath
	restoreInput = archivePath
	restoreOverwriteExisting = true
	restoreReplaceExistingData = true
	restoreAllowRollback = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0
	return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
}

// oracleRolledBackRestore (oracle 7): back up the source (archive A), advance
// its audit chain, back it up again (archive B), restore B onto a new host, then
// restore the OLDER archive A over that host. It must be refused as a rollback:
//
//	(a) with the host's database in place;
//	(b) with the host's database lost and only the witness file left. The
//	    witness was written by the restore of B from B's embedded high-water
//	    mark, so this refusal exists only if B recorded one, and the counts it
//	    names are right only if A recorded its own.
//
// Control: restoring B again over the host of (b) succeeds, so the refusal is
// about the archive's age and not about the state of the target.
//
// It does NOT verify: --allow-rollback, the anchor-directory or sealed-trail
// (accept-loss) references, a forged or corrupted mark or witness, or a
// rollback between two archives with no checkpoint between them.
func oracleRolledBackRestore(t *testing.T, w *roundTripWorld, pgBaseDSN string, extraEvents int) {
	t.Helper()
	require.NoError(t, os.Chdir(w.dir))
	configPathFlag = w.cfgPath
	key, keyID, ok := w.enc.AuditCheckpointKey()
	require.True(t, ok, "test bug: the fixture has no checkpoint key")
	w.core.SetAuditCheckpointKey(key, keyID)

	archiveA := filepath.Join(t.TempDir(), "older.tar.gz")
	countA := advanceAndCheckpoint(t, w, 1)
	_, _, outA, err := backupTables(t, archiveA)
	require.NoError(t, err, "[%s] backup of archive A: %s", w.backend, outA)

	archiveB := filepath.Join(t.TempDir(), "newer.tar.gz")
	countB := advanceAndCheckpoint(t, w, 1+extraEvents)
	require.Greater(t, countB, countA, "test bug: the chain did not advance between the two backups")
	_, _, outB, err := backupTables(t, archiveB)
	require.NoError(t, err, "[%s] backup of archive B: %s", w.backend, outB)

	// Not t.TempDir(): during seed replay its path holds a '#' ("seed#0"),
	// which the restore's read-only open of the destination database reads as a
	// URI fragment and silently skips the database comparison, so check (a)
	// would fail its source assertion
	// (docs/findings/2026-12-11-FINDING-restore-guards-skip-hash-db-path.md).
	hostDir, err := os.MkdirTemp("", "rollback-host-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(hostDir) })
	require.False(t, strings.ContainsAny(hostDir, "#?%"), "test premise: TMPDIR must not hold URI metacharacters: %s", hostDir)
	out, err := restoreIntoDir(t, w.backend, pgBaseDSN, hostDir, archiveB)
	require.NoError(t, err, "[%s] restore of archive B onto a new host: %s", w.backend, out)
	hostCfgPath := configPathFlag

	// (a) the host's database still holds the newer chain.
	out, err = restoreOverHost(t, hostDir, hostCfgPath, archiveA)
	require.Error(t, err, "[%s] rolled-back restore accepted over a host that holds the newer chain: %s", w.backend, out)
	require.ErrorContains(t, err, "refusing to restore: this backup's audit trail (", "[%s] refused, but not as a rollback", w.backend)
	require.ErrorContains(t, err, "BEHIND this host's own last known state", "[%s] refused, but not as a rollback", w.backend)
	// The witness written by the restore of B would refuse A on its own; only
	// this source text shows the database comparison ran and set the reference.
	require.ErrorContains(t, err, "set by the destination database's own audit trail",
		"[%s] refused, but not by the host's database (was its comparison skipped?)", w.backend)

	// (b) the database is lost; the witness file beside the keys survives.
	if w.backend == "postgres" {
		hostCfgPath = bkConfigureBackend(t, w.backend, hostDir, pgBaseDSN) // a new, empty database
	} else {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if rerr := os.Remove(filepath.Join(hostDir, "secrets.db"+suffix)); !os.IsNotExist(rerr) {
				require.NoError(t, rerr)
			}
		}
	}
	witnessPath := filepath.Join(hostDir, auditverify.AuditHighWaterWitnessFileName)
	witnessBefore, werr := os.ReadFile(witnessPath) // #nosec G304 -- test temp dir
	if !os.IsNotExist(werr) {
		require.NoError(t, werr)
	}

	out, err = restoreOverHost(t, hostDir, hostCfgPath, archiveA)
	require.Error(t, err, "[%s] rolled-back restore accepted once only the witness was left (archive A certifies %d events, "+
		"archive B certified %d; witness file present: %t): %s", w.backend, countA, countB, werr == nil, out)
	require.ErrorContains(t, err, fmt.Sprintf(
		"refusing to restore: this backup's audit trail (%d event(s)) is %d event(s) BEHIND this host's own last known state (%d event(s)), set by the witness file ",
		countA, countB-countA, countB), "[%s] the witness refusal must name both archives' certified counts", w.backend)
	witnessAfter, err := os.ReadFile(witnessPath) // #nosec G304 -- test temp dir
	require.NoError(t, err)
	require.Equal(t, witnessBefore, witnessAfter, "[%s] a refused restore changed the witness", w.backend)
	if w.backend == "sqlite" {
		_, serr := os.Stat(filepath.Join(hostDir, "secrets.db"))
		require.True(t, os.IsNotExist(serr), "a refused restore wrote the database file: %v", serr)
	}

	// Control: the newer archive restores over the very same target.
	out, err = restoreOverHost(t, hostDir, hostCfgPath, archiveB)
	require.NoError(t, err, "[%s] the newer archive must still restore over this host: %s", w.backend, out)
	t.Logf("[%s] oracle 7 ran: rolled-back restore refused by the database and by the witness; control restored", w.backend)
}
