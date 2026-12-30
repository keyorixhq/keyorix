package admin

// ADR-129 §5.3 / §5.4 / §6 tests 7-9: `admin restore` reads directories of
// export-checkpoint files (--anchor-dir, repeatable) as a witness, on SQLite
// and on PostgreSQL (KEYORIX_TEST_PG_DSN). Each test takes a real backup of a
// real encrypted install, exports real checkpoints signed with the install's
// KEK-derived checkpoint key into a directory, and runs the real cobra RunE
// against a separate target (a second SQLite directory, or a second
// PostgreSQL database).
//
// Flags are set by name through the cobra command, so on a tree without
// --anchor-dir these tests compile and fail at run time ("no such flag").
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const raPassphrase = "test-passphrase-1234"

// raEnv is one source install and one restore target on the same backend.
type raEnv struct {
	backend    string
	srcDir     string
	srcCfgPath string
	st         corestorage.Storage
	c          *core.KeyorixCore
	ckptKey    []byte
	dstDir     string
	dstCfgPath string
	dstDSN     string // postgres only
	srcDSN     string // postgres only
	dbPath     string // sqlite only
}

func raRun(t *testing.T, body func(t *testing.T, e *raEnv)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		e := raSetup(t, "sqlite", "", "")
		body(t, e)
	})
	t.Run("postgres", func(t *testing.T) {
		base := pgAdminTestDSN(t)
		e := raSetup(t, "postgres", pgAdminIsolatedDatabaseDSN(t, base), pgAdminIsolatedDatabaseDSN(t, base))
		body(t, e)
	})
}

func raSetup(t *testing.T, backend, srcDSN, dstDSN string) *raEnv {
	t.Helper()
	resetBackupRestoreFlags(t)
	resetRestoreAnchorDirs(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", raPassphrase)
	restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0

	e := &raEnv{backend: backend, srcDir: t.TempDir(), dstDir: t.TempDir(), dstDSN: dstDSN, srcDSN: srcDSN}
	chdirTest(t, e.srcDir)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, e.srcDir)
	require.NoError(t, svc.Initialize(raPassphrase))
	key, keyID, ok := svc.AuditCheckpointKey()
	require.True(t, ok)
	e.ckptKey = key
	if backend == "postgres" {
		e.srcCfgPath = writePostgresBackupRestoreTestConfig(t, e.srcDir, srcDSN)
		e.dstCfgPath = writePostgresBackupRestoreTestConfig(t, e.dstDir, dstDSN)
	} else {
		e.srcCfgPath = writeBackupRestoreTestConfig(t, e.srcDir, filepath.Join(e.srcDir, "secrets.db"))
		e.dbPath = filepath.Join(e.dstDir, "secrets.db")
		e.dstCfgPath = writeBackupRestoreTestConfig(t, e.dstDir, e.dbPath)
	}
	configPathFlag = e.srcCfgPath
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	e.st, err = createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	e.c = core.NewKeyorixCore(e.st)
	e.c.SetAuditCheckpointKey(key, keyID)
	return e
}

// resetRestoreAnchorDirs clears restore's --anchor-dir before and after the
// test (a no-op where the flag does not exist; the test then fails on Set).
func resetRestoreAnchorDirs(t *testing.T) {
	t.Helper()
	reset := func() {
		if f := restoreCmd.Flags().Lookup("anchor-dir"); f != nil {
			if sv, ok := f.Value.(interface{ Replace([]string) error }); ok {
				_ = sv.Replace(nil)
			}
			f.Changed = false
		}
	}
	reset()
	t.Cleanup(reset)
}

func setRestoreAnchorDirs(t *testing.T, dirs ...string) {
	t.Helper()
	resetRestoreAnchorDirs(t)
	for _, d := range dirs {
		require.NoError(t, restoreCmd.Flags().Set("anchor-dir", d), "admin restore has a repeatable --anchor-dir")
	}
}

func (e *raEnv) events(t *testing.T, n int) {
	t.Helper()
	ok := true
	for range n {
		require.NoError(t, e.st.LogAuditEvent(context.Background(), &models.AuditEvent{EventType: "secret.read",
			Description: "anchor-dir restore test event", Success: &ok, EventTime: time.Now().UTC()}))
	}
}

func (e *raEnv) checkpoint(t *testing.T) *models.AuditCheckpoint {
	t.Helper()
	cp, _, err := e.c.WriteAuditCheckpoint(context.Background())
	require.NoError(t, err)
	return cp
}

// anchor writes cp as an export-checkpoint file into dir.
func (e *raEnv) anchor(t *testing.T, cp *models.AuditCheckpoint, dir, name string) string {
	t.Helper()
	return writeBundle(t, dir, name, &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents, HeadID: uint64(cp.HeadID),
		HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: cp.Signature})
}

// backup takes a real v2 backup of the source and returns its path.
func (e *raEnv) backup(t *testing.T) string {
	t.Helper()
	chdirTest(t, e.srcDir)
	configPathFlag = e.srcCfgPath
	backupOutput = filepath.Join(t.TempDir(), "backup.tar.gz")
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "backup output:\n%s", out)
	return backupOutput
}

// archiveTenThenAnchorThirteen is the shape most tests share: a checkpoint
// over 10 events, the backup, three more events and a second checkpoint
// (13 events) exported into dir as anchor-13.json. The archive certifies 10.
func (e *raEnv) archiveTenThenAnchorThirteen(t *testing.T, dir string) (archive, anchor string) {
	t.Helper()
	e.events(t, 10)
	require.Equal(t, int64(10), e.checkpoint(t).ChainedEvents)
	archive = e.backup(t)
	e.events(t, 2) // admin.backup_created is the third
	cp := e.checkpoint(t)
	require.Equal(t, int64(13), cp.ChainedEvents, "precondition: the anchor certifies 3 events beyond the archive")
	return archive, e.anchor(t, cp, dir, "anchor-13.json")
}

func (e *raEnv) witnessPath() string {
	if e.backend == "postgres" {
		return filepath.Join(e.dstDir, auditverify.AuditHighWaterWitnessFileName)
	}
	return auditverify.WitnessPath(e.dbPath)
}

func (e *raEnv) writeWitness(t *testing.T, events int64) {
	t.Helper()
	_, err := auditverify.WriteWitnessIfHigher(e.witnessPath(), auditverify.EncodeHighWater(
		&auditverify.Checkpoint{ChainedEvents: events, HeadID: uint64(events), HeadHash: "aa", KeyVersion: "v1"}, "sig"))
	require.NoError(t, err)
}

// destinationEvents makes the target's own database hold n audit events (the
// destination floor), so the restore needs --overwrite-existing and
// --replace-existing-data to reach the rollback check.
func (e *raEnv) destinationEvents(t *testing.T, n int) {
	t.Helper()
	chdirTest(t, e.dstDir)
	cfg, err := config.Load(e.dstCfgPath)
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	ok := true
	for range n {
		require.NoError(t, st.LogAuditEvent(context.Background(), &models.AuditEvent{EventType: "user.revoked",
			Description: "destination event", Success: &ok, EventTime: time.Now().UTC()}))
	}
	closeTestStorage(st)
	restoreOverwriteExisting, restoreReplaceExistingData = true, true
}

func (e *raEnv) restore(t *testing.T, archive string) (string, error) {
	t.Helper()
	chdirTest(t, e.dstDir)
	configPathFlag = e.dstCfgPath
	restoreInput = archive
	return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
}

// requireNothingRestored: the target holds no restored database.
func (e *raEnv) requireNothingRestored(t *testing.T) {
	t.Helper()
	if e.backend == "postgres" {
		var n int64
		require.NoError(t, pgAdminRawOpen(t, e.dstDSN).Raw(
			"SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_events'").Scan(&n).Error)
		require.Zero(t, n, "a refused restore must not have loaded anything")
		return
	}
	_, err := os.Stat(e.dbPath)
	require.True(t, os.IsNotExist(err), "a refused restore must not have written the database file")
}

// Test 7: the key-dir (or SQLite) witness is absent and the destination is
// empty; only an anchor in the directory is ahead of the archive. The restore
// is refused without --allow-rollback, naming the anchor file, and writes
// nothing.
func TestAdminRestore_Postgres_OlderThanNewestAnchor_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		dir := t.TempDir()
		archive, anchor := e.archiveTenThenAnchorThirteen(t, dir)
		_, statErr := os.Stat(e.witnessPath())
		require.True(t, os.IsNotExist(statErr), "precondition: no witness file on the target")

		setRestoreAnchorDirs(t, dir)
		out, err := e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refusing to restore")
		assert.Contains(t, err.Error(), "3 event(s) BEHIND")
		assert.Contains(t, err.Error(), anchor, "the refusal names the anchor file")
		assert.Contains(t, err.Error(), "--allow-rollback")
		assert.Contains(t, out, "anchors read from: "+dir)
		assert.Contains(t, out, "1 authenticate under this archive's key and seal list")
		e.requireNothingRestored(t)
	})
}

// Test 8: reference = max(witness, newest counting anchor, destination
// floor): each is the highest in turn and sets the refusal (and is named in
// it); an archive at the newest anchor proceeds.
func TestAdminRestore_AnchorDir_MaxOfAllReferences(t *testing.T) {
	t.Run("anchor", func(t *testing.T) {
		// Two replicas' directories: A holds only the anchor the archive
		// already covers, B the newer one. The newest of all of them counts.
		raRun(t, func(t *testing.T, e *raEnv) {
			replicaA, replicaB := t.TempDir(), t.TempDir()
			e.events(t, 10)
			e.anchor(t, e.checkpoint(t), replicaA, "anchor-10.json")
			archive := e.backup(t)
			e.events(t, 2)
			anchor := e.anchor(t, e.checkpoint(t), replicaB, "anchor-13.json")
			e.writeWitness(t, 11)

			setRestoreAnchorDirs(t, replicaA, replicaB)
			out, err := e.restore(t, archive)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "3 event(s) BEHIND")
			assert.Contains(t, err.Error(), "(13 event(s))")
			assert.Contains(t, err.Error(), "anchor file "+anchor)
			assert.Contains(t, out, "anchors read from: "+replicaA+", "+replicaB)
			e.requireNothingRestored(t)

			// Only replica A's directory: a lower reference (the witness's
			// 11), never a false refusal on the anchor.
			setRestoreAnchorDirs(t, replicaA)
			_, err = e.restore(t, archive)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "1 event(s) BEHIND")
			assert.Contains(t, err.Error(), "witness file")
		})
	})
	t.Run("witness", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			dir := t.TempDir()
			archive, anchor := e.archiveTenThenAnchorThirteen(t, dir)
			e.writeWitness(t, 20)
			setRestoreAnchorDirs(t, dir)
			_, err := e.restore(t, archive)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "10 event(s) BEHIND")
			assert.Contains(t, err.Error(), "(20 event(s))")
			assert.Contains(t, err.Error(), "witness file "+e.witnessPath())
			assert.NotContains(t, err.Error(), anchor)
			e.requireNothingRestored(t)
		})
	})
	t.Run("destination", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			dir := t.TempDir()
			archive, anchor := e.archiveTenThenAnchorThirteen(t, dir)
			e.writeWitness(t, 11)
			e.destinationEvents(t, 40)
			setRestoreAnchorDirs(t, dir)
			_, err := e.restore(t, archive)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "refusing to restore")
			assert.Contains(t, err.Error(), "the destination database")
			assert.NotContains(t, err.Error(), anchor)
		})
	})
	t.Run("archive at the newest anchor proceeds", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			dir := t.TempDir()
			e.events(t, 10)
			cp := e.checkpoint(t)
			anchor := e.anchor(t, cp, dir, "anchor-10.json")
			archive := e.backup(t)
			e.writeWitness(t, 9)
			setRestoreAnchorDirs(t, dir)
			out, err := e.restore(t, archive)
			require.NoError(t, err, "output:\n%s", out)
			assert.Contains(t, out, "anchors read from: "+dir)
			assert.Contains(t, out, fmt.Sprintf("newest anchor: %s certifies 10 events through #%d", anchor, cp.HeadID))
			assert.Contains(t, out, "copy every replica's anchor directory to this host and pass each with --anchor-dir")
		})
	})
}

// Test 9: --allow-rollback past an anchor restores, leaves the directory
// exactly as it was (no file written, renamed, removed or touched; also after
// the refusal before it) and prints the accept-loss line of ADR-129 §5.4.
func TestAdminRestore_AllowRollback_LeavesAnchorsAndPrintsAcceptLossHint(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		dir := t.TempDir()
		archive, _ := e.archiveTenThenAnchorThirteen(t, dir)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "garbage.json"), []byte("{"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "README.txt"), []byte("anchors"), 0o600))
		before := anchorDirSnapshot(t, dir)
		require.Len(t, before, 3)

		setRestoreAnchorDirs(t, dir)
		_, err := e.restore(t, archive)
		require.Error(t, err)
		assert.Equal(t, before, anchorDirSnapshot(t, dir), "after a refusal")

		restoreAllowRollback = true
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
		assert.Contains(t, out, "WARNING: --allow-rollback is in effect")
		assert.Contains(t, out, "the anchors in "+dir+" certify 3 events beyond this archive: after the restore, accept the loss "+
			"with admin audit accept-loss (the chain reads BROKEN until then once servers read anchors at start)")
		assert.Equal(t, before, anchorDirSnapshot(t, dir), "after the rollback restore")
	})
}

// --allow-rollback past an anchor exported after an accepted loss the
// archive predates: the restore proceeds, the anchor stays, and the warning
// says the loss is accounted for with accept-loss.
func TestAdminRestore_AllowRollback_AnchorAfterSealPrintsAcceptLossHint(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)
		dir := t.TempDir()
		cp := &auditverify.Checkpoint{ChainedEvents: 8, HeadID: 9, HeadHash: strings.Repeat("b", 64), KeyVersion: e.keyVersion(t),
			Seals: 1, SealDigest: strings.Repeat("c", 64)}
		p := writeBundle(t, dir, "anchor-after-seal.json", &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents,
			HeadID: cp.HeadID, HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: auditverify.SignCheckpoint(cp, e.ckptKey)})
		before := anchorDirSnapshot(t, dir)

		setRestoreAnchorDirs(t, dir)
		restoreAllowRollback = true
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
		assert.Contains(t, out, "WARNING: --allow-rollback is in effect. The anchor file "+p)
		assert.Contains(t, out, "the anchor "+p+" in "+dir+" certifies a trail past an accepted loss this archive does not hold: "+
			"after the restore, accept the loss with admin audit accept-loss")
		assert.Equal(t, before, anchorDirSnapshot(t, dir))
	})
}

// The fail-closed rows of ADR-129 §5.6 for restore: a --anchor-dir that is
// missing, not a directory or unreadable refuses naming the path; one that is
// the directory restore writes into is refused; files that do not parse, and
// files under another key that certify no event past the archive's head, are a
// note; an anchor that claims this archive's key but authenticates under no
// seal list the archive holds refuses as a rollback; one under another key
// that certifies past the archive's head refuses (see
// TestAdminRestore_AnchorDir_ForeignEpochAhead_Indeterminate).
func TestAdminRestore_AnchorDir_FailClosedCases(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)

		missing := filepath.Join(t.TempDir(), "not-mounted")
		setRestoreAnchorDirs(t, missing)
		_, err := e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), missing)
		e.requireNothingRestored(t)

		notDir := writeBundle(t, t.TempDir(), "file.json", &auditverify.ExternalAnchorBundle{HeadHash: "x", Signature: "y"})
		setRestoreAnchorDirs(t, notDir)
		_, err = e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), notDir)

		setRestoreAnchorDirs(t, e.dstDir)
		_, err = e.restore(t, archive)
		require.Error(t, err, "restore writes key files and its journal there")
		assert.Contains(t, err.Error(), e.dstDir)
		e.requireNothingRestored(t)

		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			locked := t.TempDir()
			require.NoError(t, os.Chmod(locked, 0o000))
			t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
			setRestoreAnchorDirs(t, locked)
			_, err = e.restore(t, archive)
			require.Error(t, err)
			assert.Contains(t, err.Error(), locked)
		}

		unbound := t.TempDir()
		cp := &auditverify.Checkpoint{ChainedEvents: 8, HeadID: 9, HeadHash: strings.Repeat("b", 64), KeyVersion: e.keyVersion(t),
			Seals: 1, SealDigest: strings.Repeat("c", 64)}
		p := writeBundle(t, unbound, "anchor-after-seal.json", &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents,
			HeadID: cp.HeadID, HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: auditverify.SignCheckpoint(cp, e.ckptKey)})
		setRestoreAnchorDirs(t, unbound)
		_, err = e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), p)
		assert.Contains(t, err.Error(), "seal list this archive does not hold")
		e.requireNothingRestored(t)

		notes := t.TempDir()
		writeBundle(t, notes, "anchor-old-epoch.json", foreignEpochBundle(3))
		require.NoError(t, os.WriteFile(filepath.Join(notes, "garbage.json"), []byte("{not json"), 0o600))
		setRestoreAnchorDirs(t, notes)
		out, err := e.restore(t, archive)
		require.NoError(t, err, "anchors that do not authenticate and certify nothing past the archive are a note, never a refusal; output:\n%s", out)
		assert.Contains(t, out, "0 authenticate under this archive's key and seal list")
		assert.Contains(t, out, "1 signed under another key version")
		assert.Contains(t, out, "garbage.json")
		assert.Contains(t, out, "no anchor in these directories authenticates under this archive's key and seal list")

	})
}

// foreignEpochBundle is an anchor signed under key version "v0" with a key
// the archive does not hold, certifying headID events through #headID.
func foreignEpochBundle(headID uint64) *auditverify.ExternalAnchorBundle {
	cp := &auditverify.Checkpoint{ChainedEvents: int64(headID), HeadID: headID, HeadHash: strings.Repeat("a", 64), KeyVersion: "v0"}
	return &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents, HeadID: cp.HeadID, HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion,
		Signature: auditverify.SignCheckpoint(cp, bytes.Repeat([]byte{0x11}, 32))}
}

// D1 of FABLE-INFOSEC-AUDIT-1: an anchor under another checkpoint key version
// that certifies an event past the archive's head cannot be authenticated, so
// it neither proves nor rules out a rollback across a key change. The restore
// reads that INDETERMINATE and refuses, writing nothing; --allow-rollback
// overrides it, records the override and says what to do with the file.
func TestAdminRestore_AnchorDir_ForeignEpochAhead_Indeterminate(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)

		ahead := t.TempDir()
		p := writeBundle(t, ahead, "anchor-old-epoch-ahead.json", foreignEpochBundle(500))
		setRestoreAnchorDirs(t, ahead)
		_, err := e.restore(t, archive)
		require.Error(t, err, "an anchor under another key version past the archive's head is INDETERMINATE, a refusal")
		assert.Contains(t, err.Error(), "INDETERMINATE")
		assert.Contains(t, err.Error(), p)
		assert.Contains(t, err.Error(), `key version "v0"`)
		e.requireNothingRestored(t)

		restoreAllowRollback = true
		t.Cleanup(func() { restoreAllowRollback = false })
		out, err := e.restore(t, archive)
		require.NoError(t, err, "--allow-rollback overrides the INDETERMINATE refusal; output:\n%s", out)
		assert.Contains(t, out, "WARNING: --allow-rollback is in effect. The anchor file "+p)
		assert.Contains(t, out, "move it out of the anchor directory")
	})
}

// The boundary of D1: an anchor under another key version whose head is the
// archive's newest event certifies nothing the archive lacks, so it stays a
// note and the restore proceeds without --allow-rollback. The archive's head
// is read from the refusal a later head gets.
func TestAdminRestore_AnchorDir_ForeignEpochAtArchiveHead_Note(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)

		probe := t.TempDir()
		writeBundle(t, probe, "anchor-old-epoch-ahead.json", foreignEpochBundle(500))
		setRestoreAnchorDirs(t, probe)
		_, err := e.restore(t, archive)
		require.Error(t, err)
		m := regexp.MustCompile(`past this archive's newest event #(\d+)`).FindStringSubmatch(err.Error())
		require.Len(t, m, 2, "test premise: the refusal names the archive's head: %v", err)
		head, err := strconv.ParseUint(m[1], 10, 64)
		require.NoError(t, err)

		at := t.TempDir()
		writeBundle(t, at, "anchor-old-epoch-at-head.json", foreignEpochBundle(head))
		setRestoreAnchorDirs(t, at)
		out, err := e.restore(t, archive)
		require.NoError(t, err, "an anchor under another key version at the archive's head is a note; output:\n%s", out)
		assert.NotContains(t, out, "--allow-rollback is in effect")
	})
}

// keyVersion is the version the source's checkpoints carry.
func (e *raEnv) keyVersion(t *testing.T) string {
	t.Helper()
	cp, err := e.st.LatestAuditCheckpoint(context.Background())
	require.NoError(t, err)
	require.NotNil(t, cp)
	return cp.KeyVersion
}
