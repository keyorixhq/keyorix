// backup.go implements `keyorix-server admin backup` (ADR-108 §B3,
// design-b3-backup-v2.md): a consistent, offline, backend-neutral logical
// snapshot of the database and every encryption key-material file. On
// SQLite, always taken while this admin command holds the database
// exclusively (acquireDatabaseLock) -- the same "operations that need the
// database to themselves" guarantee every other admin command relies on. On
// Postgres, consistency instead comes from a single REPEATABLE READ
// snapshot transaction by default (design §4) -- the exclusive lock is an
// explicit --exclusive opt-in there, since holding it would block an
// ADR-039 HA deployment's other replicas from (re)starting for the whole
// backup, the exact availability cost those deployments choose Postgres to
// avoid.
//
// A complete backup is TWO things -- the database and the keys -- matching
// docs/SELF_HOSTING.md §5's existing manual guidance for the Docker/Postgres
// deployment shape. Every backup now writes the v2 logical format
// (internal/backupfmt) unconditionally -- design §3.6's explicit decision:
// no --format=physical escape hatch, no conditional/opt-in physical mode.
// `admin restore` still reads an old v1-physical-format archive (backup_v1_
// legacy.go) until Keyorix 1.0; this command never produces one again.
package admin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
	"gorm.io/gorm"
)

// auditHighWaterMetadataKey is the system_metadata key internal/core's
// advanceAuditHighWater (audit_checkpoint.go) writes under -- must stay
// byte-for-byte identical to that unexported constant and to
// internal/auditverify's own copy (verify.go), since all three read/write
// the exact same row. Duplicated rather than imported: server/admin cannot
// reach internal/core's unexported constant, and this package already has
// its own direct-SQL access pattern to the raw DB.
const auditHighWaterMetadataKey = "audit_checkpoint_highwater" // #nosec G101 -- metadata key name, not a credential

// backupLiveAfterReadHook, when non-nil, runs on the live-server path after
// every key-file and database read and before the key set is re-verified.
// Test-only: it lets a test change a key file at exactly that point. Always
// nil in production.
var backupLiveAfterReadHook func()

var (
	backupOutput           string
	backupPassphraseSource crypto.PassphraseSource
	backupExclusive        bool
)

// isPostgresStorage reports whether cfg is configured for Postgres storage
// -- the same two spellings storage/factory.go's own createPostgresStorage
// dispatch accepts.
func isPostgresStorage(cfg *config.Config) bool {
	return cfg.Storage.Type == "postgres" || cfg.Storage.Type == "postgresql"
}

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Create a consistent offline backup of the database and encryption keys",
	Long: `Writes a single archive (--output) containing a consistent, backend-neutral
logical snapshot of the configured database AND every encryption
key-material file (internal/keyfiles.Registry -- the same enumeration
'admin audit' checks). Neither alone is a usable backup: the database
without the keys is unreadable ciphertext, the keys without the database
are useless.

The archive's per-table manifest is signed (HMAC-SHA256, KEK-derived key) so
tampering is caught by 'admin restore' before any byte reaches the target -- not only by a post-hoc 'admin verify-audit'.

On SQLite, consistency is guaranteed by the same exclusive database lock
every admin command takes: no server (or other admin command) can be
writing while this runs -- so on SQLite, STOP THE SERVER FIRST; a backup
beside a live SQLite server is refused. On Postgres, backup instead reads
through a single REPEATABLE READ snapshot transaction by default
and works beside a LIVE server (e.g. 'docker compose exec backend ...'): the
key files are read while holding the key-rotation read lock, so no key
rotation can change them or re-encrypt rows until every read is done, and
they are re-checked afterwards -- if a rotation is in progress, or the key
files changed during the backup, it fails and leaves no archive. Pass
--exclusive for the stronger (but availability-costing) guarantee of also
holding the exclusive lock, e.g. before a major upgrade; that needs the
server stopped.

A backup is refused, with no archive written, while a key rotation's .pending
staging file exists: such an archive could not be restored on another host.
Start the server once so boot recovery completes the rotation, then back up.

--output must not already exist: each backup is a distinct, timestamped
artifact. Store it OFF this host -- a backup that never leaves the machine
it was taken on protects against nothing.

Before the archive is written the source database's audit chain is verified
(the walk 'admin verify-audit' does, with this KEK's checkpoint key). A
BROKEN chain is a warning on stderr and the backup is still taken (exit 0):
the archive then restores into a BROKEN database. --require-valid-chain
refuses instead (exit 1, no archive written) unless the verdict is VALID.

Restore with: keyorix-server admin restore --input <archive>`,
	RunE: runAdminBackup,
}

func init() {
	backupCmd.Flags().StringVar(&backupOutput, "output", "", "Path to write the backup archive to (must not already exist; required)")
	backupCmd.Flags().BoolVar(&backupExclusive, "exclusive", false,
		"Postgres only: hold this database's exclusive advisory lock for the whole backup, on top of the default "+
			"REPEATABLE READ snapshot -- v1's stronger (but HA-availability-costing) guarantee, for e.g. a maintenance-"+
			"window backup before a major upgrade. No effect on SQLite, which already always holds this lock.")
	backupCmd.Flags().BoolVar(&backupRequireValidChain, "require-valid-chain", false,
		"Refuse the backup (exit 1, no archive written) unless verify-audit on the source database says VALID. "+
			"Without it a BROKEN chain is a warning on stderr and the backup is taken (exit 0).")
	registerPassphraseFlags(backupCmd, &backupPassphraseSource)
	rootCmd.AddCommand(backupCmd)
}

// acquireLiveBackupPresence returns the shared server-presence lock a live
// (non-exclusive) Postgres backup must hold when the replicas run with
// storage.encryption.key_dir_lock: database (docs/multi-replica-keys.md): the
// key-file flocks may not be enforced across nodes, so the presence lock, as a
// replica holds it, keeps a key rotation or restore (they need it exclusively)
// out for the whole backup; live replicas share it and are not blocked.
//
// The mode is this command's own config or what the replicas recorded in the
// database, as --force decides (refuseForceUnderDatabaseKeyDirLock): a backup
// config that lacks key_dir_lock: database next to database-mode replicas must
// not skip the lock. A record that cannot be read refuses the backup (fail
// closed): it may be the database-mode one. A nil lock (nothing to hold) is a
// safe Release.
func acquireLiveBackupPresence(cfg *config.Config) (*serverguard.Presence, error) {
	databaseMode := cfg.Storage.Encryption.KeyDirLockIsDatabase()
	if !databaseMode {
		recorded, rerr := keyDirLockRecordedDatabase(cfg)
		if rerr != nil {
			return nil, fmt.Errorf("whether the replicas run with storage.encryption.key_dir_lock: database could not be verified (%v), so the backup cannot tell whether it must hold the server-presence lock. Fix the database connection and retry", rerr)
		}
		databaseMode = recorded
	}
	if !databaseMode {
		return nil, nil
	}
	presence, perr := serverguard.AcquirePresence(cfg)
	if perr != nil {
		return nil, fmt.Errorf("a key rotation or another admin command holds this database -- retry the backup after it completes: %w", perr)
	}
	return presence, nil
}

// liveBackupPresence is what a live Postgres backup holds while it runs
// (*serverguard.Presence; a nil one holds nothing and is never lost).
type liveBackupPresence interface {
	Lost() <-chan struct{}
	Release() error
}

// Test seams, never changed in production: acquireLiveBackupPresenceFn takes
// the presence lock (a test returns a fake whose Lost it closes),
// backupOutputWriteHook runs after each write to the archive, and
// backupOutputStageHook runs once the archive file is created
// (backupStageCreated, before its first byte) and once every byte is written
// (backupStageBeforeClose, before it is closed).
var (
	acquireLiveBackupPresenceFn = func(cfg *config.Config) (liveBackupPresence, error) {
		return acquireLiveBackupPresence(cfg)
	}
	backupOutputWriteHook func()
	backupOutputStageHook func(stage string)
)

const (
	backupStageCreated     = "created"
	backupStageBeforeClose = "before-close"
)

func backupOutputStage(stage string) {
	if hook := backupOutputStageHook; hook != nil {
		hook(stage)
	}
}

// errLiveBackupPresenceLost stops a backup whose lock was lost.
var errLiveBackupPresenceLost = errors.New("the backup's database lock was lost")

// presenceLost reports whether lost (nil: a lock that cannot be lost) is closed.
func presenceLost(lost <-chan struct{}) bool {
	select {
	case <-lost:
		return true
	default:
		return false
	}
}

// presenceWatchWriter refuses every write once the backup's lock (the live
// backup's presence lock, or the exclusive lock) is lost, so
// backupfmt.WriteBackup stops at its next write instead of finishing an archive
// a key rotation, a restore or a server may have raced.
type presenceWatchWriter struct {
	w    io.Writer
	lost <-chan struct{}
}

func (p *presenceWatchWriter) Write(b []byte) (int, error) {
	if presenceLost(p.lost) {
		return 0, errLiveBackupPresenceLost
	}
	n, err := p.w.Write(b)
	if hook := backupOutputWriteHook; hook != nil {
		hook()
	}
	return n, err
}

func runAdminBackup(cmd *cobra.Command, args []string) error {
	if backupOutput == "" {
		return fmt.Errorf("--output is required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if cfg.Storage.Type != "local" && cfg.Storage.Type != "sqlite" && !isPostgresStorage(cfg) {
		return fmt.Errorf("admin backup does not support storage type %q", cfg.Storage.Type)
	}
	// An interrupted restore's key files and data may not match: a backup of
	// them would carry the mismatch into every later restore.
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return err
	}
	// Before the passphrase and the locks: an interrupted rotate-kek can leave a
	// key set no passphrase opens yet, and this is the error that explains it.
	// readKeyFilesForBackup checks again under the key lock.
	if err := refusePendingKeyRotation(cfg); err != nil {
		if r, ok := errors.AsType[*pendingRotationRefusal](err); ok {
			recordBackupRefusal(cfg, r)
		}
		return machineVisibleBackupRefusal(err)
	}
	// Before the locks and the passphrase: the key unwrap below would generate
	// any key file that is missing (F2). unwrapManifestKeyFingerprint checks
	// again under the key lock.
	if cfg.Storage.Encryption.Enabled {
		if err := requireKeyFilesPresent(&cfg.Storage.Encryption, "admin backup"); err != nil {
			return fmt.Errorf("%w; no archive was written", err)
		}
	}

	// design §4: SQLite always holds the exclusive lock (VACUUM INTO's own
	// precedent, and its only consistency mechanism); Postgres holds it only
	// with --exclusive -- by default, Postgres backups run under a
	// REPEATABLE READ snapshot instead, specifically so an ADR-039 HA
	// deployment's other replicas are never blocked from (re)starting for
	// the backup's duration, the whole reason those deployments choose
	// Postgres over SQLite in the first place.
	// lostCh is the Lost channel of the lock this backup holds: the exclusive
	// lock (SQLite, --exclusive), or the live backup's presence lock (nil when it
	// holds none). An exclusive lock's loss also stops the command at once
	// (stopOnLostDatabaseLock), after the cleanup registered below removes the
	// partial archive.
	// One read of the source serves the plain attempt and the live path's staged
	// unwrap below: a piped or fd source is drained by the first read (#5315).
	// A streamed one is read before either lock (ADMIN-ORDER-TAILS-1).
	passphrase := &passphraseOnce{src: backupPassphraseSource}
	defer passphrase.wipe()
	if err := passphrase.preloadStream(cfg); err != nil {
		return err
	}
	var lostCh <-chan struct{}
	exclusivePath := !isPostgresStorage(cfg) || backupExclusive
	if exclusivePath {
		lock, err := acquireDatabaseLock(cfg)
		if err != nil {
			if isPostgresStorage(cfg) {
				return fmt.Errorf("--exclusive needs the database to itself: stop the server first, or drop "+
					"--exclusive for the default live (REPEATABLE READ snapshot) backup: %w", err)
			}
			return fmt.Errorf("on SQLite, admin backup needs the database to itself -- stop the server first "+
				"(a live backup without downtime needs Postgres): %w", err)
		}
		defer lock.Release() //nolint:errcheck
		lostCh = lock.Lost()
	} else {
		presence, perr := acquireLiveBackupPresenceFn(cfg)
		if perr != nil {
			return perr
		}
		defer presence.Release() //nolint:errcheck
		lostCh = presence.Lost()
	}

	if err := preflightBackupFreeSpace(cfg); err != nil {
		return fmt.Errorf("preflight free-space check: %w", err)
	}

	// readKeyFilesForBackup runs INSIDE unwrapManifestKey's onLocked callback
	// (SESSION-AT AT1 area 3/4) -- while the exclusive key lock from the KEK
	// derivation above is still held, not after it releases. See
	// unwrapManifestKey's own doc comment for the race this closes.
	var keyEntries []backupfmt.KeyFileEntry
	var keyBlobs [][]byte
	// own is the DEK and KEK these key files open to, checked against the
	// database's DEK epoch (refuseBackupDEKBehindDatabase, #4104) and KEK epoch
	// (refuseBackupKEKBehindDatabase, #4992) below.
	// ckpt is the audit checkpoint key of the same KEK: the source chain is
	// verified with it before the archive is written (backup_chain_check.go).
	var ckpt auditCheckpointKey
	defer func() { crypto.WipeBytes(ckpt.key) }()
	manifestKey, own, err := unwrapManifestKeyFingerprint(cfg, ".", passphrase.resolve, func() error {
		var kerr error
		keyEntries, keyBlobs, kerr = readKeyFilesForBackup(cfg)
		return kerr
	}, true, &ckpt)
	// #2602: a live server holds dek.lock exclusively for its whole lifetime,
	// so on Postgres -- where the database side needs no lock (the REPEATABLE
	// READ snapshot below) -- the key side switches to the live path instead
	// of refusing. --exclusive and SQLite never reach here live: both already
	// hold (or were refused) the database lock above.
	liveServer := false
	if err != nil && isPostgresStorage(cfg) && !backupExclusive && errors.Is(err, syscall.EWOULDBLOCK) {
		release, lerr := encryption.NewService(&cfg.Storage.Encryption, ".").AcquireKeyFileReadLock()
		if lerr != nil {
			return fmt.Errorf("a key rotation or provider migration is in progress -- retry the backup after it "+
				"completes: %w", lerr)
		}
		// Held until every read below -- the key files AND the database
		// snapshot -- is done; see liveKeyMaterial's doc comment.
		defer release()
		keyEntries, keyBlobs, manifestKey, own, err = liveKeyMaterial(cfg, passphrase.resolve, &ckpt)
		liveServer = err == nil
	}
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(manifestKey)
	if liveServer {
		fmt.Println("A live server holds the encryption key lock: taking a live backup (keys read under the " +
			"key-rotation read lock, database through one REPEATABLE READ snapshot).")
	}

	gdb, err := storage.OpenGormDB(cfg)
	if err != nil {
		return fmt.Errorf("open source database: %w", err)
	}
	defer closeGormDB(gdb)

	// design §4: the ENTIRE backup -- every table -- reads through ONE
	// REPEATABLE READ transaction/connection on Postgres, never one
	// transaction per table (closes the ordering hazard #2101 raised: no
	// window exists in which a concurrent write becomes visible to one
	// table's read but not another's, since every table sees the identical
	// snapshot taken at BEGIN). SQLite has no equivalent step here -- its
	// consistency already comes from the exclusive lock acquired above.
	readDB := gdb
	var pgSnapshotTx *gorm.DB
	if isPostgresStorage(cfg) {
		tx := gdb.Begin(&sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if tx.Error != nil {
			return fmt.Errorf("begin REPEATABLE READ snapshot transaction: %w", tx.Error)
		}
		pgSnapshotTx = tx
		readDB = tx
	}
	// Release the snapshot transaction/connection the moment reading is
	// done, not deferred to function exit: the audit write below opens a
	// SEPARATE storage connection (via withUsableStorage) which, on
	// Postgres, runs migration DDL that takes an ACCESS EXCLUSIVE lock --
	// that blocks behind ANY still-open transaction holding even a read
	// lock on the same table, including this one's own. Found live via
	// TestAdminBackupRestore_Postgres_RoundTrip: with the transaction held
	// open until function exit (defer tx.Rollback()), the backup itself
	// completed but the audit write's internal migration attempt deadlocked
	// against this process's own still-open REPEATABLE READ transaction and
	// hung for the full 10-minute test timeout.
	releaseSnapshotTx := func() {
		if pgSnapshotTx != nil {
			pgSnapshotTx.Rollback() //nolint:errcheck // read-only snapshot; rollback (not commit) is always correct to release it
			pgSnapshotTx = nil
		}
	}
	defer releaseSnapshotTx()

	highWater, err := readAuditHighWater(readDB)
	if err != nil {
		return fmt.Errorf("read audit high-water mark: %w", err)
	}
	// Before the archive file exists: a refusal must leave nothing behind.
	// Read through the same snapshot as the rows the archive will hold.
	// An archive holds only the tables this binary knows (F1): a database a
	// newer binary migrated may hold more, which a restore would then lack.
	if err := storage.RefuseSchemaNewerThanBinary(readDB, "admin backup"); err != nil {
		return fmt.Errorf("%w; no archive was written", err)
	}
	if err := refuseBackupDEKBehindDatabase(readDB, own.dek); err != nil {
		return err
	}
	if err := refuseBackupKEKBehindDatabase(readDB, own.kek); err != nil {
		return err
	}
	if err := refuseUnmigratedLegacyNotificationURLs(readDB); err != nil {
		return err
	}
	if err := checkBackupSourceChain(cfg, ckpt.key); err != nil {
		return err
	}

	f, err := os.OpenFile(backupOutput, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G304 -- operator-supplied output path, the whole point of this flag
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("--output %q already exists -- each backup is a distinct artifact, pick a new path (e.g. include a timestamp)", backupOutput)
		}
		return fmt.Errorf("create %q: %w", backupOutput, err)
	}
	// The archive is written in place: a stop on a lost exclusive lock
	// (os.Exit, no defers) must not leave a partial one behind.
	outputPath := backupOutput
	cleanup := onLostDatabaseLock(func() {
		_ = os.Remove(outputPath)
		fmt.Fprintf(os.Stderr, "admin backup: the partial archive %s was removed; this backup is not usable.\n", outputPath)
	})
	defer cleanup.drop()
	backupOutputStage(backupStageCreated)

	// The lock is what keeps a key rotation, a restore (live: the presence
	// lock under key_dir_lock: database) or a server (exclusive) out while
	// this backup reads. Once it is lost one may run beside it, so the archive
	// is not finished: writes stop at the next one, the database reads are
	// cancelled, and the check after the archive is closed fails the backup and
	// removes the file.
	out := io.Writer(f)
	if lostCh != nil {
		out = &presenceWatchWriter{w: f, lost: lostCh}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-lostCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		readDB = readDB.WithContext(ctx)
	}
	manifest, werr := backupfmt.WriteBackup(readDB, storage.CurrentSchemaEpoch(), highWater, manifestKey, keyEntries, keyBlobs, out)
	releaseSnapshotTx() // all reads are done -- release before anything below opens another connection
	if werr == nil && liveServer {
		// Belt and braces for any key-file writer that does NOT take the
		// rewrite lock (first-boot key generation, an `admin restore`
		// installing keys): never archive a key set that changed under us.
		if backupLiveAfterReadHook != nil {
			backupLiveAfterReadHook()
		}
		werr = verifyKeyFilesUnchanged(cfg, keyEntries)
	}
	if werr == nil {
		backupOutputStage(backupStageBeforeClose)
	}
	// Close, then look at the lock once more, while no lost-lock exit can run
	// (cleanup.commit): a loss up to the close fails the backup, and the exit
	// never removes an archive this reported as written.
	var commitErr error
	cleanup.commit(func() {
		cerr := f.Close()
		switch {
		case presenceLost(lostCh):
			commitErr = backupLockLostError(exclusivePath, outputPath)
		case werr != nil:
			commitErr = fmt.Errorf("write backup archive: %w", werr)
		case cerr != nil:
			commitErr = fmt.Errorf("close %q: %w", outputPath, cerr)
		default:
			return
		}
		_ = os.Remove(outputPath)
	})
	if commitErr != nil {
		return commitErr
	}

	var totalRows int64
	for _, te := range manifest.Tables {
		totalRows += te.RowCount
	}
	// The archive is a copy of the database and its keys: it is reported, and
	// kept, only once its audit row is committed (ADR-112 Amendment 9 rule 8). The
	// row comes after the snapshot, so a backup never contains its own event; a
	// refused row removes the archive and the backup fails.
	if err := auditAdminAction(cfg, "admin.backup_created",
		fmt.Sprintf("created backup archive %s (%d table(s), %d row(s), %d key file(s))",
			backupOutput, len(manifest.Tables), totalRows, len(keyEntries))); err != nil {
		if rerr := os.Remove(outputPath); rerr != nil && !os.IsNotExist(rerr) {
			return fmt.Errorf("%w; the archive %s could not be removed (%v): delete it, it is an unrecorded copy of the database and its keys", err, outputPath, rerr)
		}
		return fmt.Errorf("%w; the archive %s was removed, nothing was backed up", err, outputPath)
	}

	if len(manifest.DanglingReferences) > 0 {
		fmt.Printf("WARNING: this backup's source database has %d pre-existing dangling reference(s) "+
			"-- see the archive's MANIFEST.json for details. This backup itself succeeded; "+
			"a restore from it will refuse to load until these are fixed at the source.\n", len(manifest.DanglingReferences))
	}

	fmt.Printf("Backup written to %s (%d table(s), %d row(s) total, %d key file(s))\n",
		backupOutput, len(manifest.Tables), totalRows, len(keyEntries))
	fmt.Println("Store this archive OFF this host. Restore with:")
	fmt.Printf("  keyorix-server admin restore --input %s\n", backupOutput)
	return nil
}

// backupLockLostError is a backup's failure when its lock was lost before the
// archive was closed.
func backupLockLostError(exclusive bool, output string) error {
	if exclusive {
		return fmt.Errorf("backup stopped: this command's exclusive database lock was lost while it ran (its database connection died, "+
			"or the SQLite lock file <database>.server.lock was deleted or replaced), so a server or another admin command may have "+
			"written during the backup. The partial archive %s was removed: this backup is not usable. Check that no server or admin "+
			"command is running against this database, then re-run the backup", output)
	}
	return fmt.Errorf("live backup stopped: the server-presence lock it holds (storage.encryption.key_dir_lock: database) was lost while it ran "+
		"(its database connection died, see docs/postgresql-poolers.md, \"When a lock is lost\"), so a key rotation or restore may have run "+
		"during the backup and the archive may not match its keys. The partial archive %s was removed: this backup is not usable. Check "+
		"that no key rotation or restore is running, then re-run the backup", output)
}

// unwrapManifestKey performs the same "KEK/passphrase access" step `admin
// diagnose`'s diagnoseEncryption already does (real KEK derivation, under
// the exclusive DEK lock, released via Shutdown), then returns the
// KEK-derived backup-manifest signing key (design §5.2) -- the raw KEK
// itself never leaves internal/encryption. baseDir is where the encryption
// service looks for key-material files relative to cfg.Storage.Encryption's
// configured paths: "." for `admin backup` (the real, current key files);
// a staging directory laid out to match those same relative paths for
// `admin restore` (design §5.3: unwrap from the archive's own STAGED, still
// -wrapped key files, never the real target's, since a fresh restore target
// has none yet).
//
// onLocked, when non-nil, runs AFTER BackupManifestKey succeeds but BEFORE
// the exclusive key lock releases (Shutdown runs via defer, after onLocked
// returns) -- SESSION-AT AT1 area 3/4: `admin backup` passes
// readKeyFilesForBackup here so the live key-file set it archives is read
// while STILL holding the same exclusive lock that protects the KEK
// derivation above, not after releasing it. Before this, the lock was
// released the moment unwrapManifestKey returned, and readKeyFilesForBackup
// ran its own, separately-timed, completely unlocked os.ReadFile loop over
// MULTIPLE files (salt, wrapped-DEK, provider-specific) -- a concurrent
// `admin encryption rotate-kek`/rotate-provider, which takes this SAME
// exclusive lock for exactly this reason (AcquireExclusiveKeyLock's own doc
// comment: serializes against "an in-progress rotation/migrate-provider"),
// could acquire it, rewrite some but not all of those files, and release,
// landing entirely inside that unlocked window -- archiving a key-material
// set that is individually well-formed per file but mutually inconsistent
// as a set, unusable by a later restore. `admin restore`'s own call passes
// nil: it unwraps from the archive's own staged (already-extracted, static)
// key files, never the live target's, so no concurrent-rotation race
// applies there.
func unwrapManifestKey(cfg *config.Config, baseDir string, passphraseSource crypto.PassphraseSource, onLocked func() error) ([]byte, error) {
	return unwrapManifestKeyWith(cfg, baseDir, passphraseFrom(passphraseSource), onLocked)
}

func unwrapManifestKeyWith(cfg *config.Config, baseDir string, resolve masterPassphrase, onLocked func() error) ([]byte, error) {
	key, _, err := unwrapManifestKeyFingerprint(cfg, baseDir, resolve, onLocked, false, nil)
	return key, err
}

// auditCheckpointKey is the KEK-derived audit checkpoint key and its version
// (the fingerprint every checkpoint and export-checkpoint file carries).
type auditCheckpointKey struct {
	key     []byte
	version string
}

// unwrapManifestAndCheckpointKeys is unwrapManifestKeyWith that also returns
// the audit checkpoint key of the same KEK (restore authenticates anchor
// files with it), from the one KEK derivation.
func unwrapManifestAndCheckpointKeys(cfg *config.Config, baseDir string, resolve masterPassphrase) ([]byte, auditCheckpointKey, error) {
	var ck auditCheckpointKey
	key, _, err := unwrapManifestKeyFingerprint(cfg, baseDir, resolve, nil, false, &ck)
	return key, ck, err
}

// keyDirEpochs is what a key directory's DEK and KEK are called in the
// database: the DEK fingerprint (Service.DEKFingerprint, the value a PostgreSQL
// database's dek.epoch row names for it) and the KEK epoch (Service.KEKEpoch,
// the kek.epoch row). Neither is key material.
type keyDirEpochs struct {
	dek string
	kek string
}

func unwrapManifestKeyFingerprint(cfg *config.Config, baseDir string, resolve masterPassphrase, onLocked func() error, fingerprint bool, ckpt *auditCheckpointKey) ([]byte, keyDirEpochs, error) {
	providerType := cfg.Storage.Encryption.KeyProvider.Type
	var passphrase string
	if providerType == "" || providerType == "password" {
		passphraseBytes, err := resolve()
		if err != nil {
			return nil, keyDirEpochs{}, fmt.Errorf("no master passphrase available (%w); set KEYORIX_MASTER_PASSWORD, pass "+
				"--passphrase-fd/--passphrase-file/--passphrase-stdin, or configure storage.encryption.key_provider "+
				"(file/env/aws-kms)", err)
		}
		defer crypto.WipeBytes(passphraseBytes)
		passphrase = string(passphraseBytes)
	}

	svc := encryption.NewService(&cfg.Storage.Encryption, baseDir)
	if err := svc.AcquireExclusiveKeyLock(); err != nil {
		return nil, keyDirEpochs{}, fmt.Errorf("failed to acquire the encryption key lock: %w", encryption.WithLockContentionHint(err, "another process is using this key directory"))
	}
	defer svc.Shutdown()

	// Under the lock, right before Initialize: it would generate a missing key
	// file, and a reader must open the existing set or refuse.
	if err := requireKeyFilesPresentIn(&cfg.Storage.Encryption, baseDir, "admin backup"); err != nil {
		return nil, keyDirEpochs{}, err
	}
	if err := svc.Initialize(passphrase); err != nil {
		return nil, keyDirEpochs{}, fmt.Errorf("failed to derive/verify the KEK: %w", err)
	}
	key, _, ok := svc.BackupManifestKey()
	if !ok {
		return nil, keyDirEpochs{}, fmt.Errorf("backup-manifest signing key unavailable (encryption not enabled?)")
	}
	if ckpt != nil {
		if ckpt.key, ckpt.version, ok = svc.AuditCheckpointKey(); !ok {
			return nil, keyDirEpochs{}, fmt.Errorf("audit checkpoint key unavailable (encryption not enabled?)")
		}
	}
	if onLocked != nil {
		if err := onLocked(); err != nil {
			return nil, keyDirEpochs{}, err
		}
	}
	if !fingerprint {
		return key, keyDirEpochs{}, nil
	}
	fp, err := svc.DEKFingerprint()
	if err != nil {
		return nil, keyDirEpochs{}, fmt.Errorf("fingerprint this key directory's DEK: %w", err)
	}
	kek, err := svc.KEKEpoch()
	if err != nil {
		return nil, keyDirEpochs{}, fmt.Errorf("this key directory's KEK epoch: %w", err)
	}
	return key, keyDirEpochs{dek: fp, kek: kek}, nil
}

// preflightBackupFreeSpace implements design §7.4 for `admin backup`: refuse
// up front if --output's filesystem doesn't have enough free space, using
// the source database's current on-disk size as the estimate. SQLite has an
// actual file to stat; Postgres has no single file, so its estimate comes
// from pg_database_size(current_database()) instead -- both feed the same
// backupfmt.CheckFreeSpace check.
func preflightBackupFreeSpace(cfg *config.Config) error {
	if isPostgresStorage(cfg) {
		size, err := postgresDatabaseSize(cfg)
		if err != nil {
			return fmt.Errorf("estimate source database size: %w", err)
		}
		return backupfmt.CheckFreeSpace(backupOutput, size)
	}
	dbPath := cfg.Storage.Database.Path
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	// The file the server opens: a DSN suffix or "file:" URI names it, and a
	// raw stat of that string failed and skipped this check.
	dbFile, isRealFile := sqlitepath.DatabaseFile(dbPath)
	if !isRealFile {
		return nil // in-memory: nothing on disk to size
	}
	info, statErr := os.Stat(dbFile)
	if statErr != nil {
		return nil // a not-yet-existing source database has nothing to estimate from; migrateDatabase will fail loudly on its own if that's wrong
	}
	return backupfmt.CheckFreeSpace(backupOutput, info.Size())
}

// postgresDatabaseSize queries pg_database_size(current_database()) via a
// short-lived connection -- just for the preflight estimate, independent of
// the REPEATABLE READ snapshot transaction the real backup reads through.
func postgresDatabaseSize(cfg *config.Config) (int64, error) {
	gdb, err := storage.OpenGormDB(cfg)
	if err != nil {
		return 0, err
	}
	defer closeGormDB(gdb)
	var size int64
	if err := gdb.Raw("SELECT pg_database_size(current_database())").Scan(&size).Error; err != nil {
		return 0, err
	}
	return size, nil
}

// readKeyFile reads one key file through secretenv.OpenRegular, so a FIFO planted
// at a key-file path fails the backup instead of hanging it in open(2).
func readKeyFile(path string) ([]byte, error) {
	f, _, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// refusePendingKeyRotation fails the backup while a ".pending" rotation-staging
// file exists (#4058). keyfiles.Registry would add it to the archive, and
// `admin restore` compares the archive's key files with its target's, so the
// archive would be refused on any host without the same leftover: found only
// when the backup is needed. The file is left in place: after a committed DEK
// rotation it is the only copy of the new DEK.
//
// The salt advice is separate because boot does not always remove that file
// (keyfiles.ReconcileKeySet): a server that started has proved the active set
// opens, so a staging salt still there afterwards is unused (#4105). The DEK's
// staging file is never suggested for removal.
//
// The refusal shows in the error (exit backupRefusedExitCode with a structured
// stderr line, machineVisibleBackupRefusal), in `admin validate --posture`
// (collectBackupRefusalPosture) and, where storage can be opened without
// changing anything, as an admin.backup_refused audit event
// (recordBackupRefusal). The unused staging salt is removed with
// `admin encryption clear-stale-salt-pending`, never by this command.
func refusePendingKeyRotation(cfg *config.Config) error {
	pending, err := keyfiles.PendingRotationFiles(&cfg.Storage.Encryption, ".")
	if err != nil {
		return fmt.Errorf("could not tell whether a key rotation is pending, so the backup was not taken: %w", err)
	}
	if len(pending) == 0 {
		return nil
	}
	paths := make([]string, len(pending))
	saltAdvice := ""
	dek := false
	for i, p := range pending {
		paths[i] = p.Path
		if !p.Salt {
			dek = true
		}
		if p.Salt {
			saltAdvice = fmt.Sprintf(" %[1]s is the KEK salt's staging file. After an interrupted rotate-kek the start may need it and the "+
				"new passphrase, and if it is refused, follow the recovery it prints. A server start that succeeds and leaves %[1]s in "+
				"place (its log says the file \"can be deleted\") has proved that the active key set opens without it: the rotation never "+
				"changed the active keys, and every backup is refused until the file is gone. Remove it with "+
				"`keyorix-server admin encryption clear-stale-salt-pending` (server stopped; `--dry-run` shows its decision first): it removes %[1]s only when no DEK "+
				"staging file is present, no `admin encryption rotate-kek` is running and the active key set opens with the current "+
				"passphrase without it, records that in the audit chain, and refuses otherwise; then back up again.", p.Path)
		}
	}
	return &pendingRotationRefusal{paths: paths, dek: dek, msg: fmt.Sprintf("backup refused: a key rotation is running or was interrupted (found %s). "+
		"An archive taken now would include that staging file and `admin restore` would refuse it on any other host, so no archive was "+
		"written and no key file was changed. If a rotation is running, wait for it to finish. Otherwise start the server once so boot "+
		"recovery completes the rotation, then back up again.%s Never delete a DEK's .pending file by hand: it can be the only copy of the "+
		"new DEK. `admin validate --posture` reports this state until it is resolved",
		strings.Join(paths, ", "), saltAdvice)}
}

// pendingRotationRefusal is refusePendingKeyRotation's refusal while staging
// files are present (not a failed check).
type pendingRotationRefusal struct {
	paths []string
	dek   bool // the DEK's staging file is among them: never removed by hand
	msg   string
}

func (e *pendingRotationRefusal) Error() string { return e.msg }

// backupRefusedExitCode is the exit status of a backup refused because a
// key-rotation staging file is present (#4105). It is distinct from 1 (every
// other failure) so a cron wrapper can tell "backups are blocked until someone
// acts" from a transient failure. Documented in docs/SELF_HOSTING.md.
const backupRefusedExitCode = 4

// backupRefusedLine is the one structured stderr line that comes with
// backupRefusedExitCode, for wrappers that match output rather than the exit
// status. Its reason is keyfiles.BackupRefusedReasonStagingFile, the one the
// server reports in security.backup_refused; kept a single literal so
// docs/operator/startup-refusals.md's Match text stays greppable
// (TestDocumentedRefusalsExistInCode), and pinned to the constant by
// TestBackupRefusedLine_ReasonIsTheServerSignalsReason.
const backupRefusedLine = "keyorix-backup-refused reason=key-rotation-staging-file exit_code=%d files=%q"

// machineVisibleBackupRefusal turns refusePendingKeyRotation's refusal into
// backupRefusedExitCode plus the structured line. A failed check (not a
// refusal) stays a plain error with exit 1.
func machineVisibleBackupRefusal(err error) error {
	r, ok := errors.AsType[*pendingRotationRefusal](err)
	if !ok {
		return err
	}
	fmt.Fprintf(os.Stderr, backupRefusedLine+"\n", backupRefusedExitCode, strings.Join(r.paths, ","))
	return newExitCodeError(backupRefusedExitCode, err)
}

// readKeyFilesForBackup reads every file internal/keyfiles.BackupRegistry
// enumerates and computes its checksum. That is keyfiles.Registry without the
// Shamir share files: an archive must not carry the shares, or it alone would
// rebuild the KEK (FABLE-INFOSEC-CLAIMS-1 D-A).
func readKeyFilesForBackup(cfg *config.Config) ([]backupfmt.KeyFileEntry, [][]byte, error) {
	if err := refusePendingKeyRotation(cfg); err != nil {
		return nil, nil, err
	}
	specs, err := keyfiles.BackupRegistry(&cfg.Storage.Encryption, ".")
	if err != nil {
		return nil, nil, fmt.Errorf("build key-file registry: %w", err)
	}
	entries := make([]backupfmt.KeyFileEntry, len(specs))
	blobs := make([][]byte, len(specs))
	for i, spec := range specs {
		data, rerr := readKeyFile(spec.Path)
		if rerr != nil {
			return nil, nil, fmt.Errorf("read key file %q: %w", spec.Path, rerr)
		}
		sum := sha256.Sum256(data)
		entries[i] = backupfmt.KeyFileEntry{
			OriginalPath: spec.Path,
			TarName:      fmt.Sprintf("keyfiles/%d", i),
			Mode:         uint32(spec.Mode),
			SHA256:       hex.EncodeToString(sum[:]),
			Size:         int64(len(data)),
		}
		blobs[i] = data
	}
	return entries, blobs, nil
}

// readAuditHighWater reads the raw "audit_checkpoint_highwater"
// system_metadata value from the SAME connection backupfmt.WriteBackup will
// read table data from, under the SAME exclusive lock, so it reflects
// exactly the state being backed up -- empty if no checkpoint has ever been
// written on this install (a fresh/young install, not an error).
func readAuditHighWater(gdb *gorm.DB) (string, error) {
	var meta models.SystemMetadata
	err := gdb.Where("key = ?", auditHighWaterMetadataKey).Take(&meta).Error
	switch {
	case err == nil:
		return meta.Value, nil
	case errors.Is(err, gorm.ErrRecordNotFound):
		return "", nil
	default:
		return "", err
	}
}

// liveKeyMaterial is `admin backup`'s key side when a live server holds
// dek.lock (#2602): it reads the live key-file set and derives the
// backup-manifest signing key from a STAGED copy of exactly those bytes,
// never by initializing an encryption Service against the live key
// directory (INV-ENCRYPTION-01: nothing may Initialize there without
// dek.lock, which the live server holds). The staged copy gets its own,
// uncontended dek.lock, so unwrapManifestKey runs unchanged against it.
//
// The caller must hold the key-file rewrite lock in shared mode
// (Service.AcquireKeyFileReadLock) across this call AND the database
// snapshot read, so no rotation can rewrite these files -- or commit a
// re-encryption sweep -- in between. It also returns the staged DEK's
// fingerprint (unwrapManifestKeyAndDEK), the same bytes as the live one's. A live server itself never rewrites
// key files after startup; verifyKeyFilesUnchanged re-checks the set after
// the database read for any writer that does not take that lock.
func liveKeyMaterial(cfg *config.Config, resolve masterPassphrase, ckpt *auditCheckpointKey) ([]backupfmt.KeyFileEntry, [][]byte, []byte, keyDirEpochs, error) {
	entries, blobs, err := readKeyFilesForBackup(cfg)
	if err != nil {
		return nil, nil, nil, keyDirEpochs{}, err
	}
	stagingDir, err := os.MkdirTemp("", "keyorix-admin-backup-keys-*")
	if err != nil {
		return nil, nil, nil, keyDirEpochs{}, fmt.Errorf("create key staging directory: %w", err)
	}
	defer os.RemoveAll(stagingDir) //nolint:errcheck
	stagedCfg := *cfg
	stagedCfg.Storage.Encryption = stagedEncryptionConfig(cfg.Storage.Encryption, stagingDir)
	for i, e := range entries {
		dest := stagedKeyPath(stagingDir, e.OriginalPath)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return nil, nil, nil, keyDirEpochs{}, fmt.Errorf("stage key file %q: %w", e.OriginalPath, err)
		}
		if err := os.WriteFile(dest, blobs[i], 0o600); err != nil {
			return nil, nil, nil, keyDirEpochs{}, fmt.Errorf("stage key file %q: %w", e.OriginalPath, err)
		}
	}
	key, own, err := unwrapManifestKeyFingerprint(&stagedCfg, stagingDir, resolve, nil, true, ckpt)
	if err != nil {
		return nil, nil, nil, keyDirEpochs{}, err
	}
	return entries, blobs, key, own, nil
}

// stagedKeyPath mirrors a live key-file path under stagingDir: a relative
// path keeps its shape (the staged Service's baseDir is stagingDir), an
// absolute one is re-rooted beneath it.
func stagedKeyPath(stagingDir, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Join(stagingDir, p)
	}
	return filepath.Join(stagingDir, filepath.Clean(p))
}

// stagedEncryptionConfig rewrites every key-file path keyfiles.BackupRegistry
// enumerates (salt, DEK, write-capable providers' wrapped KEK -- across the
// primary provider and its fallbacks) to its staged mirror. Relative paths
// already resolve under the staged baseDir and are left as-is; absolute ones
// are re-rooted, matching stagedKeyPath. Shamir share files are not staged
// (they are never archived): they keep naming the live files, made absolute
// so nothing resolves a relative one under the staged baseDir. Any other
// provider input (an env var, a KEK file, a KMS key ID) is only ever READ by
// KEK derivation and is left pointing where it is.
func stagedEncryptionConfig(enc config.EncryptionConfig, stagingDir string) config.EncryptionConfig {
	reroot := func(p string) string {
		if p != "" && filepath.IsAbs(p) {
			return stagedKeyPath(stagingDir, p)
		}
		return p
	}
	var stageProvider func(kp config.KeyProviderConfig) config.KeyProviderConfig
	stageProvider = func(kp config.KeyProviderConfig) config.KeyProviderConfig {
		kp.WrappedKeyPath = reroot(kp.WrappedKeyPath)
		if kp.ShamirShareFiles != nil {
			shares := make([]string, len(kp.ShamirShareFiles))
			for i, sh := range kp.ShamirShareFiles {
				shares[i] = sh
				if abs, err := filepath.Abs(sh); sh != "" && err == nil {
					shares[i] = abs
				}
			}
			kp.ShamirShareFiles = shares
		}
		if kp.Fallbacks != nil {
			fbs := make([]config.KeyProviderConfig, len(kp.Fallbacks))
			for i, fb := range kp.Fallbacks {
				fbs[i] = stageProvider(fb)
			}
			kp.Fallbacks = fbs
		}
		return kp
	}
	enc.SaltPath = reroot(enc.SaltPath)
	enc.DEKPath = reroot(enc.DEKPath)
	enc.KeyProvider = stageProvider(enc.KeyProvider)
	return enc
}

// verifyKeyFilesUnchanged re-reads the live key-file set after a live
// backup's database read and refuses the backup if any file was added,
// removed or rewritten since it was archived.
func verifyKeyFilesUnchanged(cfg *config.Config, archived []backupfmt.KeyFileEntry) error {
	now, _, err := readKeyFilesForBackup(cfg)
	if err != nil {
		return fmt.Errorf("re-read key files after the database snapshot: %w", err)
	}
	if len(now) != len(archived) {
		return fmt.Errorf("the encryption key files changed during the backup (%d file(s) before, %d after) -- "+
			"refusing to write an archive whose keys may not match its data; retry the backup", len(archived), len(now))
	}
	for i := range now {
		if now[i].OriginalPath != archived[i].OriginalPath || now[i].SHA256 != archived[i].SHA256 {
			return fmt.Errorf("the encryption key file %q changed during the backup -- refusing to write an archive "+
				"whose keys may not match its data; retry the backup", archived[i].OriginalPath)
		}
	}
	return nil
}
