// restore.go implements `keyorix-server admin restore` (ADR-108 §B3,
// design-b3-backup-v2.md): the other half of admin backup. Dispatches on
// the archive's own declared format_version: v2 (backupfmt, the only format
// `admin backup` writes) is restored; v1 (physical, SQLite-only, #2099) is
// refused outright. It carried no manifest signature (KFZ-2026-186), and the
// reader, runAdminRestoreV1 and --accept-unsigned-v1 were removed rather than
// kept behind an opt-in.
//
// Refuses, rather than silently overwriting, an existing non-empty database
// or key file unless --overwrite-existing is given -- restoring into
// existing data is exactly the "trade loud failure for silent data loss"
// mistake this repo's engineering practices call out.
package admin

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/spf13/cobra"
	"gorm.io/gorm"
)

// restoreFileMode is the mode every restored file (database and key files
// alike) is written with, regardless of what the archive's own manifest
// records -- a crafted manifest must never be able to make a restored
// key/DB file group- or world-readable. See writeRestoredFile.
const restoreFileMode = 0600

// defaultMaxRestoreEntryBytes/defaultMaxRestoreTotalBytes bound how much
// decompressed data restore will hold (per staged file, and in total) before
// refusing an archive -- an archive (gzip+tar) can decompress to far more
// bytes than it occupies on disk, and an operator restoring from
// removable/untrusted media has no independent way to know an archive is
// hostile before restore reads it. 1 GiB per file is generous headroom for
// a keyorix secrets database table or key-material file;
// --max-entry-bytes/--max-total-bytes raise it for a legitimately larger
// deployment.
const (
	defaultMaxRestoreEntryBytes = 1 << 30
	defaultMaxRestoreTotalBytes = 2 * defaultMaxRestoreEntryBytes
)

var (
	restoreInput             string
	restoreOverwriteExisting bool
	restoreAllowRollback     bool
	restoreMaxEntryBytes     int64
	restoreMaxTotalBytes     int64
	restorePassphraseSource  crypto.PassphraseSource
)

var restoreCmd = &cobra.Command{
	Use:   "restore",
	Short: "Restore the database and encryption keys from a backup archive created by `admin backup`",
	Long: `Restores the database and every encryption key-material file from an archive
'admin backup' created, then applies any pending migration the same way
'admin migrate' does -- so an old backup restored under a newer binary ends
up ready to start, not merely restored to its old schema.

The archive's manifest is signature-verified (HMAC-SHA256, KEK-derived key)
BEFORE any byte reaches the real target -- an
authenticity check a plain checksum cannot provide, since anyone who can
edit the archive can recompute a checksum to match. Restore also runs
'admin verify-audit' automatically on the archive's audit chain inside the
load, BEFORE anything is installed, under the checkpoint key unwrapped from
the archive's key files, and refuses (nothing installed) if the chain is
BROKEN. A check without that key is refused too unless
--forensic-keyless-verify is given (recorded in the audit trail). An archive
with no signed checkpoint at all reports INDETERMINATE and is restored.

The load also ends the credentials the archive carried: every session,
personal access token, machine credential and service-account token, unused
MFA recovery code, password-reset and setup link, and in-flight MFA or SSO
step. Users sign in again and tokens are reissued; a token revoked or a code
used after the backup was taken cannot come back. Dynamic-secret leases are
not touched. --keep-credentials keeps them valid (recorded in the audit
trail).

Each restored file is written atomically (temp file + fsync + rename into
the target directory, which is itself fsynced afterward), so a failure or
crash partway through never leaves a target file truncated or half-written.

The key files and the data are installed together or not at all: the
archive's key files are staged next to their targets, the data is loaded
(PostgreSQL: one transaction; SQLite: into a staged database file), and only
once that load has committed are the staged key files (and the SQLite file)
renamed into place. A restore that fails before that point leaves the live
key files and data exactly as they were. One killed after it leaves a
restore journal (.keyorix-restore-journal.json, next to the SQLite database
or the first key file): the server and 'admin backup' refuse to run until
'admin restore --recover' finishes the restore (data committed) or undoes it
(data not committed).

Refuses to overwrite an existing, non-empty database or key file unless
--overwrite-existing is given. Restore into a fresh/empty data dir with the
SAME config (same key-material paths) the backup was taken from. With
--overwrite-existing, an existing file is renamed aside to
<path>.pre-restore-<timestamp> rather than truncated or overwritten in
place, so an unrecoverable mistake during the restore still has a way back;
on PostgreSQL the target's tables are emptied inside the load transaction.
--overwrite-existing alone is for re-running a restore into an empty
(migrated) database: a target database that holds data (any row outside
system_metadata) is refused, with nothing changed, unless
--replace-existing-data is given as well. On PostgreSQL those rows are
deleted and only a backup of the target keeps them: take one first.

Rollback protection: restoring an OLDER backup
than this host has already progressed past can silently resurrect access an
admin has since revoked (a suspended account, a deleted machine credential,
a rotated role grant) -- the restored database simply doesn't know the
revocation happened. Restore compares the archive's own certified audit
high-water mark against a host-local witness file
(<data-dir>/.audit-highwater-witness, sibling to the database, maintained by
every server this host has run) BEFORE writing anything to disk, and refuses
if the archive is behind. Pass --allow-rollback for a genuine disaster-
recovery restore of an intentionally older backup -- this writes an audit
event to the restored database recording exactly how far back the restore
went, once the chain is writable again.

--anchor-dir (repeatable) also reads every *.json 'export-checkpoint' file in a
directory kept outside the database (ADR-129): the newest one that
authenticates under the archive's checkpoint key and seal list is a third
reference, and a refusal names the file. Files under another key version or
that do not parse are listed, never trusted and never a refusal. A directory
that is missing or unreadable, or one this restore writes into, refuses; so
does an anchor under the archive's key but under a seal list the archive does
not hold (exported after an accepted loss the backup predates), unless
--allow-rollback. The restore never writes, renames or removes a file there:
after a --allow-rollback restore the newer anchors stay, and the events they
certify beyond the archive are accounted for with 'admin audit accept-loss'.
With one directory per replica, copy each to this host and pass each.

An archive taken under the old (v1, pre-2026-09-28) physical/SQLite-only
format is refused: it carries no manifest signature, so nothing proves its
database file is the one that was backed up, and this binary no longer reads
it. The target may be SQLite or PostgreSQL, whichever backend the
config points at, regardless of the backend the v2 archive came from; for
PostgreSQL the target database must already exist, and be empty unless
--overwrite-existing (and, if it holds data, --replace-existing-data) is
given.`,
	RunE: runAdminRestore,
}

// retiredFormatVersion is the v1 format_version value: recognised only to be refused.
const retiredFormatVersion = 1

func init() {
	restoreCmd.Flags().StringVar(&restoreInput, "input", "", "Path to the backup archive to restore from (required)")
	restoreCmd.Flags().BoolVar(&restoreOverwriteExisting, "overwrite-existing", false, "Overwrite an existing, non-empty database or key file (dangerous)")
	restoreCmd.Flags().BoolVar(&restoreReplaceExistingData, "replace-existing-data", false,
		"With --overwrite-existing: also replace a target database that holds data (PostgreSQL: its rows are deleted; dangerous)")
	restoreCmd.Flags().BoolVar(&restoreAllowRollback, "allow-rollback", false, "Proceed even though this backup is behind this host's own audit trail (dangerous -- see the rollback-protection note above)")
	restoreCmd.Flags().Int64Var(&restoreMaxEntryBytes, "max-entry-bytes", defaultMaxRestoreEntryBytes,
		"Reject the archive if any single entry decompresses to more than this many bytes")
	restoreCmd.Flags().Int64Var(&restoreMaxTotalBytes, "max-total-bytes", defaultMaxRestoreTotalBytes,
		"Reject the archive if its total decompressed size across all entries exceeds this many bytes")
	restoreCmd.Flags().BoolVar(&restoreRecover, "recover", false,
		"Resolve a restore that was interrupted (process killed, power loss) after it started installing: finish it if its data was committed, undo it otherwise")
	restoreCmd.Flags().BoolVar(&restoreVerbose, "verbose", false,
		"Print load progress lines (table, rows, elapsed) on stderr even when stderr is not a terminal")
	registerPassphraseFlags(restoreCmd, &restorePassphraseSource)
	rootCmd.AddCommand(restoreCmd)
}

func runAdminRestore(cmd *cobra.Command, args []string) error {
	if restoreInput == "" && !restoreRecover {
		return fmt.Errorf("--input is required")
	}
	restorePassphrase = &passphraseOnce{src: restorePassphraseSource}
	defer restorePassphrase.wipe()

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if cfg.Storage.Type != "local" && cfg.Storage.Type != "sqlite" && !isPostgresStorage(cfg) {
		return fmt.Errorf("admin restore does not support storage type %q", cfg.Storage.Type)
	}

	if !restoreRecover {
		if err := refuseQuestionMarkSQLitePath(cfg); err != nil {
			return err
		}
	}

	// Every later step stats, stages and renames onto cfg's path, so it must be
	// the file the server opens.
	if err := resolveRestoreSQLitePath(cfg); err != nil {
		return err
	}

	// Before the lock: the lock file is created beside the database, so an
	// --anchor-dir equal to the database directory must be refused first.
	if !restoreRecover {
		if err := refuseRestoreIntoAnchorDirs(cfg); err != nil {
			return err
		}
	}

	// Before anything is created or removed: the Shamir shares are not in the
	// archive, so the KEK can only be rebuilt from the ones on this host.
	if !restoreRecover {
		if err := refuseMissingShamirShares(cfg); err != nil {
			return err
		}
	}

	// A streamed passphrase before the database lock (ADMIN-ORDER-TAILS-1).
	if err := restorePassphrase.preloadStream(cfg); err != nil {
		return err
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	if restoreRecover {
		return runAdminRestoreRecover(cfg)
	}
	keyLock, err := acquireRestoreKeyLock(cfg)
	if err != nil {
		return err
	}
	defer keyLock.Abandon()
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return err
	}
	if !forceFlag {
		// No journal: any staged file beside the live ones is an orphan of a
		// restore killed before it wrote one (never under --force, which may
		// run beside another command holding the lock).
		if err := removeOrphanStagedFiles(cfg); err != nil {
			return err
		}
	}

	version, err := peekFormatVersion(restoreInput)
	if err != nil {
		err = fmt.Errorf("read backup archive %q: %w", restoreInput, err)
		if errors.Is(err, fs.ErrNotExist) {
			return err // no archive was opened: nothing to record
		}
		return recordRestoreRefusal(cfg, restoreRefusalArchiveUnreadable, err)
	}
	switch version {
	case retiredFormatVersion: // 1
		// v1 carried no manifest signature, and this dispatch trusts the archive's own format_version:
		// a signed v2 archive whose database was edited and relabelled 1 would otherwise skip the
		// signature check altogether (KFZ-2026-186). The v1 reader was removed; there is no opt-in.
		return recordRestoreRefusal(cfg, restoreRefusalFormatVersion, fmt.Errorf("backup archive %q is in the retired v1 format, which this binary no longer reads: it carries no "+
			"manifest signature, so nothing proves its database file is the one that was backed up. Restore it with a "+
			"release that still reads v1 into an intermediate SQLite database, then take a v2 backup (docs/UPGRADING.md, section 4)",
			restoreInput))
	case backupfmt.FormatVersion: // 2
		return runAdminRestoreV2(cfg, keyLock)
	default:
		return recordRestoreRefusal(cfg, restoreRefusalFormatVersion, fmt.Errorf("backup archive format version %d is not supported by this binary (supports version %d)",
			version, backupfmt.FormatVersion))
	}
}

// refuseQuestionMarkSQLitePath refuses a SQLite restore whose configured
// database path holds a '?'. The server opens a plain path only up to the '?'
// (the rest is DSN parameters), while restore's checks and renames use the
// whole string: the checks found no file, and the "staged" database, opened
// through the server's own code, was the live one.
func refuseQuestionMarkSQLitePath(cfg *config.Config) error {
	if isPostgresStorage(cfg) || !strings.Contains(cfg.Storage.Database.Path, "?") {
		return nil
	}
	return fmt.Errorf("admin restore: storage.database.path %q holds a '?': the server reads everything from the '?' on as "+
		"connection parameters, so restore cannot tell which file it would replace (nothing was changed). Set "+
		"storage.database.path to the database file's own path (the part before the '?'; move or rename the file first "+
		"if its real name holds a '?') and run the restore again", cfg.Storage.Database.Path)
}

// resolveRestoreSQLitePath replaces a SQLite storage.database.path spelled as a
// "file:" URI (or ":memory:") with the file the server opens, as
// sqlitepath.DatabaseFile resolves it, so restore's checks, staging and renames
// act on the same file. A path that names no file (in-memory) is refused:
// there is nothing on disk to restore into. A URI holding a '?' never gets here
// outside --recover (refuseQuestionMarkSQLitePath); a plain path is left as is.
func resolveRestoreSQLitePath(cfg *config.Config) error {
	raw := cfg.Storage.Database.Path
	if isPostgresStorage(cfg) || (!strings.HasPrefix(raw, "file:") && raw != ":memory:") {
		return nil
	}
	file, isRealFile := sqlitepath.DatabaseFile(raw)
	if !isRealFile {
		return fmt.Errorf("admin restore: storage.database.path %q is an in-memory database: there is no file to restore into "+
			"(nothing was changed). Set storage.database.path to the database file's path and run the restore again", raw)
	}
	cfg.Storage.Database.Path = file
	return nil
}

// peekFormatVersion reads just enough of the archive (its first tar entry,
// which must be MANIFEST.json) to learn whether it is the supported v2 format or the
// retired v1 one that is refused. Whatever it returns, a v2 archive is still read and
// its manifest signature verified by runAdminRestoreV2.
func peekFormatVersion(path string) (int, error) {
	f, err := secretenv.OpenRegularNamed("backup archive", path) // operator-supplied input path; a FIFO is refused, not waited on
	if err != nil {
		return 0, err
	}
	defer f.Close() //nolint:errcheck

	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, fmt.Errorf("not a valid backup archive (gzip): %w", err)
	}
	defer gz.Close() //nolint:errcheck
	tr := tar.NewReader(gz)

	hdr, err := tr.Next()
	if err != nil {
		return 0, fmt.Errorf("read tar entry: %w", err)
	}
	if hdr.Name != "MANIFEST.json" {
		return 0, fmt.Errorf("archive's first entry is %q, expected MANIFEST.json -- not a keyorix-server admin backup", hdr.Name)
	}
	// A generous but bounded cap for the peek alone -- the real per-format
	// reader (backupfmt.ExtractArchive) re-applies the
	// operator-configured --max-entry-bytes immediately after this returns.
	data, err := io.ReadAll(io.LimitReader(tr, 64<<20))
	if err != nil {
		return 0, fmt.Errorf("read manifest: %w", err)
	}
	var probe struct {
		FormatVersion int `json:"format_version"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return 0, fmt.Errorf("parse manifest: %w", err)
	}
	return probe.FormatVersion, nil
}

// saturatingQuadruple returns n*4, clamped to math.MaxInt64 rather than
// silently overflowing into a negative int64 -- archiveInfo.Size() is a real
// file's size and realistically nowhere near this range on any filesystem
// today, but CheckFreeSpace's own fail-closed guarantee (internal/backupfmt/
// preflight.go) is only as good as what its caller hands it, and a negative
// requiredBytes here would otherwise reach CheckFreeSpace's own refusal for
// a different, confusing reason.
func saturatingQuadruple(n int64) int64 {
	if n < 0 || n > math.MaxInt64/4 {
		return math.MaxInt64
	}
	return n * 4
}

// runAdminRestoreV2 is the current (design-b3-backup-v2.md) restore path.
func runAdminRestoreV2(cfg *config.Config, keyLock *restoreKeyLock) (err error) { // NOSONAR -- cognitive complexity, orchestrates §5.3's full stage-then-verify-then-commit sequence in one place deliberately
	isPG := isPostgresStorage(cfg)
	// refusal names the check running now while it is one that refuses the
	// archive (restore_refusal_audit.go): from the free-space preflight to the
	// rollback protection. The target checks before it stay unrecorded, since
	// they promise a byte-identical target; the steps after it are failures of
	// an accepted restore, which the journal covers.
	refusal := ""
	defer func() {
		if err != nil && refusal != "" {
			err = recordRestoreRefusal(cfg, refusal, err)
		}
	}()

	dbPath := cfg.Storage.Database.Path
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	if isPG {
		if err := refuseNonEmptyPostgresTarget(cfg); err != nil {
			return err
		}
	} else if err := refuseNonEmptyExisting("database", dbPath); err != nil {
		return err
	}
	if err := refusePopulatedRestoreTarget(cfg, dbPath); err != nil {
		return err
	}
	if err := refuseNewerRotationProtocolAtRestoreTarget(cfg, dbPath); err != nil {
		return err
	}
	targetKeyPaths, err := expectedKeyFilePaths(cfg)
	if err != nil {
		return err
	}
	for _, p := range targetKeyPaths {
		if err := refuseNonEmptyExisting("key file", p); err != nil {
			return err
		}
	}
	if err := refuseExistingKeySetManifest(cfg); err != nil {
		return err
	}
	anchorDirs, configuredAnchorDir, err := readRestoreAnchorDirsFor(cfg, isPG, dbPath, targetKeyPaths)
	if err != nil {
		return err
	}

	archiveInfo, err := os.Stat(restoreInput)
	if err != nil {
		return fmt.Errorf("stat %q: %w", restoreInput, err)
	}
	refusal = restoreRefusalPreflight
	stagingDir, err := os.MkdirTemp("", "keyorix-admin-restore-*")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	defer os.RemoveAll(stagingDir) //nolint:errcheck
	// Staging needs roughly the uncompressed archive size again on top of
	// what's already on disk (the compressed archive itself); 4x the
	// compressed size is a deliberately generous, simple estimate (design
	// §7.4 doesn't mandate a precise compression-ratio calculation). Checked
	// where the staging directory actually is ($TMPDIR, often a different and
	// smaller filesystem than the archive's), since that is what fills up.
	if err := backupfmt.CheckFreeSpace(stagingDir, saturatingQuadruple(archiveInfo.Size())); err != nil {
		return fmt.Errorf("preflight free-space check for the staging directory %s (set TMPDIR to a larger filesystem): %w", stagingDir, err)
	}

	refusal = restoreRefusalArchiveUnreadable
	archiveFile, err := secretenv.OpenRegularNamed("backup archive", restoreInput) // operator-supplied input path; a FIFO is refused, not waited on
	if err != nil {
		return fmt.Errorf("open %q: %w", restoreInput, err)
	}
	manifest, err := backupfmt.ExtractArchive(archiveFile, stagingDir, restoreMaxEntryBytes, restoreMaxTotalBytes)
	_ = archiveFile.Close()
	if err != nil {
		return fmt.Errorf("extract backup archive %q: %w", restoreInput, err)
	}

	refusal = restoreRefusalPreflight
	if manifest.Backend != backupfmt.Backend {
		return fmt.Errorf("backup archive is format %q, this binary writes/expects %q -- restore refuses to mix formats",
			manifest.Backend, backupfmt.Backend)
	}
	if storage.SchemaEpochTooNew(manifest.SchemaEpoch) {
		return fmt.Errorf("backup archive's schema epoch %d is newer than this binary's schema epoch %d (ADR-097) -- "+
			"this backup was taken by a newer version of Keyorix; upgrade this binary before restoring it",
			manifest.SchemaEpoch, storage.CurrentSchemaEpoch())
	}
	// The signed manifest stays as archived; only the files restore installs
	// leave out a salt this config no longer reads (#4504 F2).
	keyFiles := manifest.KeyFiles
	if i := unusedArchivedSaltIndex(cfg, len(keyFiles), func(i int) string { return keyFiles[i].OriginalPath }); i >= 0 {
		keyFiles = slices.Delete(slices.Clone(keyFiles), i, i+1)
	}
	if keyFiles, err = withoutArchivedShamirShares(cfg, keyFiles, targetKeyPaths); err != nil {
		return err
	}
	if err := validateKeyFileSetV2(keyFiles, targetKeyPaths); err != nil {
		return err
	}

	// design §5.3 step 2: unwrap the KEK from the archive's own STAGED
	// (still-wrapped) key files -- never the real target's, which has none
	// yet on a fresh restore. kekStagingDir is laid out with the SAME
	// relative paths cfg.Storage.Encryption expects, so the exact same
	// internal/encryption code path `admin diagnose`/`admin backup` use
	// works unmodified, just pointed elsewhere.
	refusal = restoreRefusalKeyUnwrap
	stagedCfg, kekStagingDir, err := stageKeyFilesForKEKUnwrap(cfg, stagingDir, keyFiles, targetKeyPaths)
	if err != nil {
		return err
	}
	manifestKey, ckptKey, err := unwrapManifestAndCheckpointKeys(stagedCfg, kekStagingDir, restorePassphrase.resolve)
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(manifestKey)
	defer crypto.WipeBytes(ckptKey.key)

	refusal = restoreRefusalSignature
	if !backupfmt.VerifyManifestSignature(manifest, manifestKey) {
		return fmt.Errorf("backup archive's manifest signature is invalid -- the archive may be corrupted or " +
			"tampered with; restore refuses")
	}
	// The archive's own recorded DEK rotation protocol, read from its signed
	// system_metadata (#5295): the target's is checked above, before extraction.
	refusal = restoreRefusalRotationProtocol
	if err := refuseNewerRotationProtocolInArchive(stagingDir, manifest); err != nil {
		return err
	}
	printRetiredArchiveTables(manifest)
	refusal = restoreRefusalRollback

	// Rollback protection (§6.3) -- BEFORE any write to the real target,
	// reusing checkRollbackProtection UNCHANGED (the same function #2233
	// added and this restore path's v1 sibling still uses) by re-encoding
	// the v2 manifest's structured Checkpoint back into the same encoded
	// string shape ParseHighWater already knows. On Postgres, dbPath is
	// replaced by a synthesized identity path (postgresTargetIdentityPath)
	// used ONLY for its directory component (auditverify.WitnessPath) --
	// there is no single database file to open directly, so every count
	// below is read via the Postgres-specific helpers instead.
	identityPath := dbPath
	var destinationFloor, newerSubstantive int64
	// The archive's seal records (staged system_metadata, covered by the
	// manifest signature checked above) give its mark its seal binding: the
	// manifest's Checkpoint carries no seal fields (#5200).
	archiveSeals, err := archiveSealRecords(stagingDir, manifest)
	if err != nil {
		return fmt.Errorf("read the archive's seal records: %w", err)
	}
	highWaterEncoded, sealNote, err := archiveSealedHighWater(manifest.Checkpoint, archiveSeals, ckptKey)
	if err != nil {
		return err
	}
	if sealNote != "" {
		fmt.Println(sealNote)
	}
	archiveRaw, err := archiveHeadFromStagedAuditEvents(stagingDir, manifest)
	if err != nil {
		return fmt.Errorf("read the archived database's audit event count: %w", err)
	}
	if isPG {
		identityPath, err = postgresTargetIdentityPath(cfg)
		if err != nil {
			return err
		}
		destinationFloor, err = postgresAuditEventCount(cfg)
		if err != nil {
			return fmt.Errorf("read existing destination database's audit event count: %w", err)
		}
		newerSubstantive, err = postgresAuditEventsNewerThan(cfg, archiveRaw)
		if err != nil {
			return fmt.Errorf("read existing destination database's newer audit events: %w", err)
		}
	} else {
		destinationFloor, err = readExistingDatabaseAuditEventCount(dbPath)
		if err != nil {
			return fmt.Errorf("read existing destination database's audit event count: %w", err)
		}
		newerSubstantive, err = destinationEventsNewerThan(dbPath, archiveRaw)
		if err != nil {
			return fmt.Errorf("read existing destination database's newer audit events: %w", err)
		}
	}
	var anchors *restoreAnchors
	switch {
	case len(anchorDirs) > 0:
		anchors = classifyRestoreAnchors(anchorDirs, ckptKey, archiveSeals)
		for _, line := range anchors.lines {
			fmt.Println(line)
		}
		if err := refuseEmptyConfiguredAnchorDir(configuredAnchorDir, stagingDir, manifest, ckptKey); err != nil {
			return err
		}
		if err := refuseConfiguredAnchorDirWithoutOwnAnchor(configuredAnchorDir, stagingDir, manifest, ckptKey, archiveSeals); err != nil {
			return err
		}
	case isPG:
		fmt.Println("no anchor directory read: on PostgreSQL only the witness file a restore leaves in the key directory and the destination database " +
			"are compared with this archive; set audit.anchor_publication.dir, or pass --anchor-dir with the directory your export-checkpoint runs fill")
	}
	rollbackCheck, err := checkRollbackProtectionAnchored(highWaterEncoded, identityPath, destinationFloor, archiveRaw, newerSubstantive, anchors)
	if err != nil {
		return err
	}
	refusal = ""

	// Only past every check above: stage the key files, load the data, and
	// install both only once the load has committed (restore_commit.go).
	restoreTS := time.Now().UTC().Format("20060102T150405Z")
	keyFileData := make([][]byte, len(keyFiles))
	for i, entry := range keyFiles {
		path, rerr := backupfmt.StagedPath(stagingDir, entry.TarName)
		if rerr != nil {
			return rerr
		}
		data, rerr := os.ReadFile(path) // #nosec G304 -- StagedPath keeps it inside stagingDir; checksum-verified by ExtractArchive
		if rerr != nil {
			return fmt.Errorf("read staged key file %q: %w", entry.TarName, rerr)
		}
		keyFileData[i] = data
	}
	journalPath, err := restorejournal.Path(cfg)
	if err != nil {
		return err
	}
	if journalPath == "" {
		return fmt.Errorf("internal error: no restore journal location for this config")
	}
	// One set, staged before anything is installed: these key files form one
	// encryption configuration's required set (keyfiles.Registry), and a host
	// with only SOME of them present can never start. The key-set manifest
	// recording them is staged as part of the same set.
	entries, err := prepareRestoredKeySet(cfg, targetKeyPaths, keyFileData)
	if err != nil {
		return fmt.Errorf("stage key file set: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			discardStagedEntries(entries)
		}
	}()
	if err := restoreStepHook("staged"); err != nil {
		return err
	}
	journal := restorejournal.Journal{
		Backend:   "sqlite",
		Timestamp: restoreTS,
		Overwrite: restoreOverwriteExisting,
		CompletedEvent: fmt.Sprintf("restored from backup archive %s (created %s, format v2)",
			restoreInput, manifest.CreatedAt.Format(time.RFC3339)),
	}
	if rollbackCheck.archiveEncoded != "" || rollbackCheck.overrodeRollback {
		witnessPath, werr := filepath.Abs(auditverify.WitnessPath(identityPath))
		if werr != nil {
			return fmt.Errorf("resolve the rollback-protection witness path: %w", werr)
		}
		journal.WitnessPath, journal.WitnessValue = witnessPath, rollbackCheck.archiveEncoded
	}
	if rollbackCheck.overrodeRollback {
		journal.RollbackOverrideEvent = rollbackOverrideEventText(rollbackCheck)
	}
	// Ending the credentials is the default and part of the restore, so it is
	// told in admin.restore_completed; keeping them is an opt-out with its own
	// event, like --allow-rollback.
	if restoreKeepCredentials {
		journal.CredentialsKeptEvent = credentialsKeptEventText
	} else {
		journal.CompletedEvent += "; " + credentialsEndedEventText
	}
	journal.VerifiedBeforeInstall = true
	if len(ckptKey.key) == 0 && restoreForensicKeylessVerify {
		journal.ForensicKeylessEvent = forensicKeylessEventText
	}
	// The load verifies the archive's audit chain before it commits; a
	// refusal there is the archive's, recorded like the checks above.
	defer func() {
		if isRestoreChainRefusal(err) {
			refusal = restoreRefusalAuditChain
		}
	}()

	if isPG {
		journal.Backend = "postgres"
		if journal.Token, err = newRestoreToken(); err != nil {
			return err
		}
		journal.Entries = entries
		if err := restorejournal.Write(journalPath, journal); err != nil {
			return err
		}
		if committed, err = loadPostgresRestore(cfg, manifest, stagingDir, journal.Token, rollbackCheck.auditIDFloor, ckptKey.key); err != nil {
			if !committed {
				if rerr := restorejournal.Remove(journalPath); rerr != nil {
					return fmt.Errorf("%w (and removing the restore journal failed: %v -- run `keyorix-server admin restore --recover`)", err, rerr)
				}
			}
			return err
		}
	} else {
		absDB, aerr := filepath.Abs(dbPath)
		if aerr != nil {
			return fmt.Errorf("resolve %q: %w", dbPath, aerr)
		}
		stagedDB := fmt.Sprintf("%s.restoring-%s", absDB, restoreTS)
		entries = append(entries, restorejournal.Entry{Path: absDB, Staged: stagedDB, SQLiteDB: true})
		if err := buildStagedSQLiteRestore(cfg, stagedDB, manifest, stagingDir, rollbackCheck.auditIDFloor, ckptKey.key); err != nil {
			return err
		}
		if entries[len(entries)-1].SHA256, err = restorejournal.HashFile(stagedDB); err != nil {
			return fmt.Errorf("hash staged database: %w", err)
		}
		if err := restoreStepHook("loaded"); err != nil {
			return err
		}
		journal.Entries = entries
		if err := restorejournal.Write(journalPath, journal); err != nil {
			return err
		}
		committed = true
		if err := restoreStepHook("journal-written"); err != nil {
			return err
		}
	}

	// The journal is on disk: every key writer's journal check now refuses, and
	// the steps after the install open the restored key set themselves.
	keyLock.Release()
	if err := installJournalEntries(journalPath, &journal); err != nil {
		return restoreInterruptedError(journalPath, err)
	}

	// Reported only once finishRestore has recorded it in the audit chain.
	if err := finishRestore(cfg, journalPath, journal, ""); err != nil {
		return err
	}

	retired := backupfmt.RetiredTablesIn(manifest)
	var totalRows int64
	for _, te := range manifest.Tables {
		totalRows += te.RowCount
	}
	for _, te := range retired {
		totalRows -= te.RowCount
	}
	fmt.Printf("Restored %d table(s), %d row(s), %d key file(s) from %s (backup created %s)\n",
		len(manifest.Tables)-len(retired), totalRows, len(keyFiles), restoreInput, manifest.CreatedAt.Format(time.RFC3339))
	if restoreOverwriteExisting {
		fmt.Printf("The replaced key files and database were kept as <path>.pre-restore-%s.\n", restoreTS)
	}
	fmt.Println("Run 'keyorix-server admin diagnose' to further confirm the restore.")
	return nil
}

// loadPostgresRestore is the PostgreSQL commit point: migrations, then ONE
// transaction that clears the target (--overwrite-existing), loads the
// archive, resyncs sequences (audit_events past auditIDFloor and the restored
// retention anchor signed with ckptKey, see restore_audit_id_floor.go) and writes token. committed reports whether that
// transaction committed; when its COMMIT fails ambiguously the token is read
// back, and an unreadable outcome keeps the journal (committed stays true so
// the caller does not discard what --recover may still need).
func loadPostgresRestore(cfg *config.Config, manifest backupfmt.Manifest, stagingDir, token string, auditIDFloor int64, ckptKey []byte) (committed bool, err error) {
	if err := restoreStepHook("journal-written"); err != nil {
		return false, err
	}
	fmt.Println("Running migrations against the target database...")
	migrated, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		return false, fmt.Errorf("migrate restored database: %w", err)
	}
	closeStorage(migrated) // only needed to run the migrations
	targetDB, err := storage.OpenGormDB(cfg)
	if err != nil {
		return false, fmt.Errorf("open freshly-migrated target database: %w", err)
	}
	defer closeGormDB(targetDB)

	fmt.Println("Loading data into the restored database in one transaction...")
	loadErr := targetDB.Transaction(func(tx *gorm.DB) error {
		if restoreOverwriteExisting {
			if err := clearPostgresRestoreTarget(tx); err != nil {
				return err
			}
		}
		if err := backupfmt.LoadArchiveWithProgress(tx, manifest, stagingDir, newStderrRestoreProgress().callback()); err != nil {
			return err
		}
		if err := backfillOTPExpiryForOlderArchive(tx, manifest); err != nil {
			return err
		}
		if err := verifyAndEndCredentialsInLoad(tx, cfg, auditverify.BackendPostgres, ckptKey); err != nil {
			return err
		}
		// Every restored row carries its original, explicit id; PostgreSQL
		// never advances a sequence for an explicit-value INSERT. See
		// resyncPostgresSequences.
		if err := resyncPostgresSequences(tx); err != nil {
			return fmt.Errorf("resync Postgres sequences after restore: %w", err)
		}
		floor, err := restoredAuditIDFloor(tx, auditIDFloor, ckptKey)
		if err != nil {
			return err
		}
		if err := raisePostgresAuditIDFloor(tx, floor); err != nil {
			return err
		}
		if err := raisePostgresHistoricalIDFloors(tx); err != nil {
			return err
		}
		if err := writePostgresRestoreToken(tx, token); err != nil {
			return fmt.Errorf("record the restore's commit token: %w", err)
		}
		return restoreStepHook("loaded")
	})
	if loadErr == nil {
		return true, restoreStepHook("committed")
	}
	done, qerr := postgresRestoreTokenCommitted(cfg, token)
	if qerr != nil {
		return true, fmt.Errorf("load backup data: %w -- and whether it committed cannot be read back (%v); the "+
			"restore journal is kept: run `keyorix-server admin restore --recover`", loadErr, qerr)
	}
	if done {
		return true, nil // the COMMIT reached the database; carry on installing the key files
	}
	return false, fmt.Errorf("load backup data: %w -- nothing was changed: the transaction rolled back and the "+
		"live key files were never touched", loadErr)
}

// buildStagedSQLiteRestore creates, migrates and loads the restored database
// at stagedDB (next to the live one, which stays untouched), moves its
// audit_events id past auditIDFloor and the restored retention anchor signed
// with ckptKey and every parent id past the ids a purge kept as history
// (raiseSQLiteHistoricalIDFloors), then closes it and folds any WAL into
// the file so a single rename can install it.
func buildStagedSQLiteRestore(cfg *config.Config, stagedDB string, manifest backupfmt.Manifest, stagingDir string, auditIDFloor int64, ckptKey []byte) (err error) {
	defer func() {
		if err != nil {
			_ = os.Remove(stagedDB)
			_ = removeStagedSQLiteSidecars(stagedDB)
		}
	}()
	stagedCfg := *cfg
	stagedCfg.Storage.Database.Path = stagedDB
	fmt.Println("Running migrations against a fresh staged database...")
	st, err := storage.NewStorageFactory().CreateStorage(&stagedCfg)
	if err != nil {
		return fmt.Errorf("migrate restored database: %w", err)
	}
	if c, ok := st.(interface{ Close() error }); ok {
		_ = c.Close()
	}
	targetDB, err := storage.OpenGormDB(&stagedCfg)
	if err != nil {
		return fmt.Errorf("open freshly-migrated staged database: %w", err)
	}
	fmt.Println("Loading data into the staged database...")
	loadErr := targetDB.Transaction(func(tx *gorm.DB) error {
		if err := backupfmt.LoadArchiveWithProgress(tx, manifest, stagingDir, newStderrRestoreProgress().callback()); err != nil {
			return err
		}
		if err := backfillOTPExpiryForOlderArchive(tx, manifest); err != nil {
			return err
		}
		if err := verifyAndEndCredentialsInLoad(tx, cfg, auditverify.BackendSQLite, ckptKey); err != nil {
			return err
		}
		floor, err := restoredAuditIDFloor(tx, auditIDFloor, ckptKey)
		if err != nil {
			return err
		}
		if err := raiseSQLiteAuditIDFloor(tx, floor); err != nil {
			return err
		}
		return raiseSQLiteHistoricalIDFloors(tx)
	})
	if loadErr == nil {
		loadErr = targetDB.Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error
	}
	closeGormDB(targetDB)
	if loadErr != nil {
		return fmt.Errorf("load backup data: %w -- nothing was changed: the live database and key files were never touched", loadErr)
	}
	if info, serr := os.Stat(stagedDB + "-wal"); serr == nil && info.Size() > 0 {
		return fmt.Errorf("staged database %q still has a non-empty WAL after closing -- refusing to install it", stagedDB)
	}
	if err := removeStagedSQLiteSidecars(stagedDB); err != nil {
		return err
	}
	f, err := os.Open(stagedDB) // #nosec G304 -- dbPath-derived staging name
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck
	return f.Sync()
}

// validateKeyFileSetV2 checks the archive's key-file entries against the target's
// expected key-file paths.
func validateKeyFileSetV2(archived []backupfmt.KeyFileEntry, target []string) error {
	if len(archived) != len(target) {
		return fmt.Errorf("backup archive has %d key file(s) but this config's encryption settings expect %d -- "+
			"restore refuses a partial/mismatched key-file set", len(archived), len(target))
	}
	for i, entry := range archived {
		if entry.OriginalPath != target[i] {
			return fmt.Errorf("backup archive's key file #%d is for path %q, this config expects %q -- "+
				"restore refuses a mismatched key-file set (restore into the same config the backup was taken from)",
				i, entry.OriginalPath, target[i])
		}
	}
	return nil
}

// unusedArchivedSaltIndex returns the index of the archived key file that is
// the KEK salt cfg's salt_path names while no configured provider reads it, or
// -1. An install that kept salt_path after leaving the password provider
// (migrate-provider keeps it) archived [salt, DEK, ...] before #4395 dropped
// an unused salt from keyfiles.Registry; restore then compared that against
// the shorter set and refused every such backup. The salt is not installed:
// nothing reads it. Logged, so the skipped file is not silent.
func unusedArchivedSaltIndex(cfg *config.Config, n int, originalPath func(int) string) int {
	salt := keyfiles.UnusedSaltPath(&cfg.Storage.Encryption, ".")
	if salt == "" {
		return -1
	}
	for i := range n {
		if originalPath(i) == salt {
			fmt.Fprintf(os.Stderr, "restore: not installing the archived KEK salt %s: storage.encryption.salt_path names it, "+
				"but no configured key provider reads a salt; remove salt_path from the config\n", salt)
			return i
		}
	}
	return -1
}

// stageKeyFilesForKEKUnwrap copies each archive key file's ALREADY-STAGED,
// checksum-verified bytes (in stagingDir/<TarName>, per ExtractArchive) into
// a fresh subdirectory mirroring the paths cfg.Storage.Encryption expects,
// and returns a copy of cfg whose key paths point at that mirror -- so
// unwrapManifestKey can point a real encryption.Service at it unmodified.
//
// #2604: every staged path must land INSIDE the staging directory. A
// relative key path already did; an ABSOLUTE one (the Docker image's
// /app/keys/... config) used to resolve, via keyfiles.Registry, to the real
// target path itself, so this "staging" step wrote the archive's key files
// straight into the target's key directory -- and commitRestoredFile's
// concurrent-creation guard then (correctly) refused to overwrite them,
// failing every restore onto a fresh, empty keys volume. stagedKeyPath/
// stagedEncryptionConfig (backup.go) re-root absolute paths under the
// staging directory instead; the guard itself is unchanged.
//
// targetKeyPaths is expectedKeyFilePaths(cfg), already validated 1:1 against
// keyFileEntries by validateKeyFileSetV2. Destinations are derived from it
// (config), never from the archive's own key-file metadata.
func stageKeyFilesForKEKUnwrap(cfg *config.Config, stagingDir string, keyFileEntries []backupfmt.KeyFileEntry, targetKeyPaths []string) (*config.Config, string, error) {
	kekDir := filepath.Join(stagingDir, "kek-material")
	if err := os.MkdirAll(kekDir, 0700); err != nil {
		return nil, "", fmt.Errorf("create KEK-unwrap staging directory: %w", err)
	}
	if len(targetKeyPaths) != len(keyFileEntries) {
		return nil, "", fmt.Errorf("internal error: %d expected key-file paths but %d archive key files", len(targetKeyPaths), len(keyFileEntries))
	}
	for i, entry := range keyFileEntries {
		path, err := backupfmt.StagedPath(stagingDir, entry.TarName)
		if err != nil {
			return nil, "", err
		}
		data, err := os.ReadFile(path) // #nosec G304 -- StagedPath keeps it inside stagingDir; checksum-verified by ExtractArchive
		if err != nil {
			return nil, "", fmt.Errorf("read staged key file %q: %w", entry.TarName, err)
		}
		// dest is computed from targetKeyPaths[i] (cfg.Storage.Encryption via
		// keyfiles.Registry) and kekDir only -- never from entry, the
		// archive-controlled metadata data was read from above. gosec's taint
		// analysis (G703) flags this write because data and dest both trace
		// back through the same loop iteration, but only the ARRAY INDEX
		// correlates with entry, not the path value.
		dest := stagedKeyPath(kekDir, targetKeyPaths[i])
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return nil, "", fmt.Errorf("create directory for staged key file %q: %w", dest, err)
		}
		if err := os.WriteFile(dest, data, 0600); err != nil { // #nosec G703 -- dest is config-derived (see above), not archive-controlled
			return nil, "", fmt.Errorf("stage key file at %q: %w", dest, err)
		}
	}
	stagedCfg := *cfg
	stagedCfg.Storage.Encryption = stagedEncryptionConfig(cfg.Storage.Encryption, kekDir)
	return &stagedCfg, kekDir, nil
}

// checkpointBundleToHighWaterString converts a v2 manifest's structured
// Checkpoint (design §5.4's ExternalAnchorBundle shape) back into the exact
// encoded string shape auditverify.ParseHighWater/EncodeHighWater use --
// letting checkRollbackProtection stay completely unchanged (and therefore
// exactly as tested) across both the v1 and v2 restore paths. nil (no
// checkpoint recorded -- a fresh/young source install) encodes to "".
func checkpointBundleToHighWaterString(b *auditverify.ExternalAnchorBundle) string {
	if b == nil {
		return ""
	}
	cp := &auditverify.Checkpoint{
		ChainedEvents: b.ChainedEvents,
		HeadID:        b.HeadID,
		HeadHash:      b.HeadHash,
		KeyVersion:    b.KeyVersion,
		DeploymentID:  b.DeploymentID,
	}
	return auditverify.EncodeHighWater(cp, b.Signature)
}

// archiveSealedHighWater is the archive's high-water mark with the seal
// binding its signature was made under (#5200). The manifest's Checkpoint has
// no seal fields, so a mark written after an accepted audit loss would
// otherwise read as unsealed: a sealed host would refuse its own newest
// backup, and the witness the restore writes would lose the seal. With seal
// records in the archive, the mark is authenticated under the archive's
// checkpoint key against each seal list the archive holds (none, the first
// record, ..., all of them) and re-encoded under the one it verifies with, so
// the comparison and the witness both carry that binding.
//
// Fail closed: a mark under this archive's key version that verifies under no
// seal list the archive holds (altered, or signed under a seal digest the
// archive does not carry) refuses. A mark under another key version (signed
// before a KEK rotation) cannot be authenticated here and keeps the unsealed
// encoding, which orders below any sealed witness; the note says so.
func archiveSealedHighWater(b *auditverify.ExternalAnchorBundle, seals []*auditverify.Seal, ck auditCheckpointKey) (encoded, note string, err error) {
	if b == nil || len(seals) == 0 {
		return checkpointBundleToHighWaterString(b), "", nil
	}
	if b.KeyVersion != ck.version {
		return checkpointBundleToHighWaterString(b), fmt.Sprintf("note: this archive holds %d audit loss acceptance seal(s), but its checkpoint "+
			"is signed under key version %s, not this archive's %s, so its seal list cannot be confirmed: it is compared as a mark from "+
			"before any seal (a host whose witness is sealed refuses it without --allow-rollback)", len(seals), b.KeyVersion, ck.version), nil
	}
	bindings := auditverify.AnchorBindings(seals)
	_, k, ok := auditverify.AuthenticateAnchor(b, [][]byte{ck.key}, bindings)
	if !ok {
		return "", "", fmt.Errorf("refusing to restore: the backup archive's audit checkpoint (%d events through #%d) does not authenticate "+
			"under this archive's checkpoint key and any of the %d seal list(s) its audit seal records allow -- the manifest or its seal "+
			"records may be corrupted or tampered with", b.ChainedEvents, b.HeadID, len(bindings))
	}
	cp := &auditverify.Checkpoint{
		ChainedEvents: b.ChainedEvents,
		HeadID:        b.HeadID,
		HeadHash:      b.HeadHash,
		KeyVersion:    b.KeyVersion,
		Seals:         bindings[k].Seals,
		SealDigest:    bindings[k].Digest,
		DeploymentID:  b.DeploymentID,
	}
	return auditverify.EncodeHighWater(cp, b.Signature), "", nil
}

// archiveHeadFromStagedAuditEvents returns the archived database's raw
// MAX(audit_events.id) -- the v2 equivalent of v1's
// auditEventCountFromDBBytes, computed by scanning the staged
// audit_events.ndjson file (rows are written in primary-key-ascending
// order, design §3.3, so the LAST successfully-parsed row's ID is the
// max) instead of querying a single-file SQLite image, since v2 has no
// such single file. 0 if the archive has no audit_events table entry at
// all (an install that never logged an event).
func archiveHeadFromStagedAuditEvents(stagingDir string, manifest backupfmt.Manifest) (int64, error) {
	var tarName string
	for _, te := range manifest.Tables {
		if te.Name == "audit_events" {
			tarName = te.TarName
			break
		}
	}
	if tarName == "" {
		return 0, nil
	}
	path, err := backupfmt.StagedPath(stagingDir, tarName)
	if err != nil {
		return 0, err
	}
	f, err := os.Open(path) // #nosec G304 -- StagedPath keeps it inside stagingDir; checksum-verified by ExtractArchive
	if err != nil {
		return 0, fmt.Errorf("open staged audit_events file: %w", err)
	}
	defer f.Close() //nolint:errcheck

	var maxID int64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<30)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var row struct {
			ID uint
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return 0, fmt.Errorf("decode staged audit_events row: %w", err)
		}
		// #nosec G115 -- row.ID is an audit_events auto-increment primary key;
		// reaching math.MaxInt64 would require over 9.2 quintillion rows, not
		// a realistic overflow surface (the same reasoning this codebase's
		// preflight.go already applies to a filesystem block count/size
		// conversion).
		if int64(row.ID) > maxID {
			maxID = int64(row.ID)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("read staged audit_events file: %w", err)
	}
	return maxID, nil
}

// rollbackCheckOutcome is checkRollbackProtection's result: whether the
// restore was allowed to proceed past a detected rollback, the size of that
// gap (for the audit event runAdminRestoreV2 writes once the restored
// chain is writable again), and the archive's own raw encoded high-water
// value (so the caller can advance the witness file to it after a
// successful restore, without re-parsing the manifest).
type rollbackCheckOutcome struct {
	overrodeRollback bool
	gapEvents        int64
	// archiveHead and knownHead are audit event ids: the archive's own head and
	// the newest head the host's witness, anchors or destination database know.
	// The audit event names them rather than gapEvents, because ids skip (a
	// sequence cache, rolled-back inserts), so a distance of ids is not a count
	// of events.
	archiveHead    int64
	knownHead      int64
	archiveEncoded string
	// auditIDFloor is, on an override, the highest audit head id the archive,
	// the witness, the anchors that verify under the archive's checkpoint key
	// version and seal list, or the destination know. An anchor file that does
	// not verify that way (another key version, or a seal list the archive does
	// not hold) still counts toward knownHead and the override text but is left
	// out of this floor (#6329). The restored audit_events id is moved past it
	// (restore_audit_id_floor.go) so the lost ids stay vacant and accept-loss
	// can seal exactly them.
	// Without an override it is the newer of the destination's and the
	// archive's head, so ids the replaced database wrote stay unused.
	auditIDFloor int64
}

// checkRollbackProtection implements design-b3-backup-v2.md §6.3: compares
// the archive's own certified audit-trail progress (highWaterEncoded, empty
// if the source install had never written a checkpoint) against this host's
// witness file (sibling to dbPath, maintained by every server this host has
// run) BEFORE the caller writes anything to disk. Returns an error
// (refusing the restore) if the archive is behind and --allow-rollback was
// not given; any note worth printing is returned alongside a nil error
// otherwise. Shared unchanged by both the v1 and v2 restore paths --
// checkpointBundleToHighWaterString adapts v2's structured Checkpoint into
// this same encoded-string contract rather than this function changing.
//
// Reference = max(witness file, destinationFloor) -- destinationFloor (see
// readExistingDatabaseAuditEventCount) is the CURRENT destination database's
// own live raw audit-event count, read moments ago, right before this
// restore would overwrite it (0 when there is no pre-existing destination
// database). The witness file alone only advances on a checkpoint
// (scheduled, default every 24h, or on-demand) or a prior restore -- a
// change made to the destination since the last checkpoint would not have
// touched the witness at all. destinationFloor closes that gap: it has no
// checkpoint delay, because it is read directly, right now, from the exact
// database this restore is about to destroy.
//
// Three cases, per §6.3 (reference substituted for "witness" throughout):
//   - reference is 0 (no witness AND no pre-existing destination database):
//     nothing to compare against (a genuinely fresh host, or the first
//     restore ever run on this one) -- proceed. This is the legitimate
//     bootstrap case, not a gap to close.
//   - archive's high-water >= reference: this backup is at least as current
//     as anything this host has certified or the destination itself
//     contains -- proceed normally.
//   - archive's high-water < reference: refuse unless --allow-rollback.
//
// A malformed manifest.AuditHighWater (non-empty but unparseable -- a
// tampered or corrupted manifest) and a malformed witness file (exists but
// unparseable) are BOTH treated as hard errors, never silently downgraded to
// "absent" -- deleting or corrupting either one must not be a way to evade
// this check.
func checkRollbackProtection(highWaterEncoded, dbPath string, destinationFloor, archiveRaw, newerSubstantive int64) (rollbackCheckOutcome, error) {
	return checkRollbackProtectionAnchored(highWaterEncoded, dbPath, destinationFloor, archiveRaw, newerSubstantive, nil)
}

// checkRollbackProtectionAnchored is checkRollbackProtection with the anchor
// directories as a third reference (ADR-129 §5.3): reference = max(witness
// file, newest anchor under the archive's key and seal list, destination
// floor), seals ordered first, and the refusal names what set the reference.
// An anchor that claims the archive's key but authenticates under none of
// its seal lists was exported after an accepted loss the archive predates
// (or was altered): refused like the witness's seal case. With
// --allow-rollback the anchors stay where they are and the warning says how
// to account for the events they certify (§5.4).
func checkRollbackProtectionAnchored(highWaterEncoded, dbPath string, destinationFloor, archiveRaw, newerSubstantive int64, anchors *restoreAnchors) (rollbackCheckOutcome, error) {
	var archiveSigned int64
	archiveCP := &auditverify.Checkpoint{}
	if highWaterEncoded != "" {
		var ok bool
		archiveCP, _, ok = auditverify.ParseHighWater(highWaterEncoded)
		if !ok {
			return rollbackCheckOutcome{}, fmt.Errorf(
				"backup archive's manifest carries an audit high-water value that does not parse -- " +
					"the manifest may be corrupted or tampered with; restore refuses rather than treat this as if the archive had no recorded history")
		}
		archiveSigned = archiveCP.ChainedEvents
	}
	// archiveRaw is an audit event id (MAX(id) of the staged audit_events), not a count.
	archiveHead := max(headIDInt64(archiveCP.HeadID), archiveRaw)

	witnessPath := auditverify.WitnessPath(dbPath)
	witnessCP, _, found, err := auditverify.ReadWitness(witnessPath)
	if err != nil {
		return rollbackCheckOutcome{}, fmt.Errorf(
			"could not read the rollback-protection witness file %q: %w -- investigate before proceeding "+
				"(a corrupted witness is not treated as absent)", witnessPath, err)
	}
	printAnchorHints := func() {
		for _, line := range anchors.acceptLossHints(archiveSigned) {
			fmt.Println(line)
		}
	}

	// Two independent comparisons, each between values of the same kind:
	//   - raw: the live destination database's MAX(audit_events.id) vs the
	//     archived database's own MAX(audit_events.id);
	//   - signed: the host witness's and the newest anchor's certified
	//     high-water vs the archive's certified high-water.
	// The archive is behind if ANY says so; the reported gap is the largest.
	var gap, archiveEvents, reference, knownHead int64
	var source string
	// overrideHead is the head and audit id floor an override records: the
	// newest id the destination, the archive, the witness or the anchors know.
	// knownHead follows whichever reference set the gap, so a witness or
	// anchor with the larger gap but an older head must not lower it below
	// the destination's own newest id (#5426).
	overrideHead := func() int64 {
		return max(destinationFloor, knownHead, archiveHead, newestKnownHead(archiveCP, witnessCP, found, anchors))
	}
	// overrideFloor is the audit id floor an override records: the same
	// without the anchors that are not authenticated against the restored key
	// (foreign, unbound), which only a planted file could push to a head id
	// that makes every later audited write fail (#6329).
	overrideFloor := func() int64 {
		return max(destinationFloor, knownHead, archiveHead, newestAuthenticatedHead(archiveCP, witnessCP, found, anchors))
	}
	// Raw: only events newer than the archive's own head that are NOT the
	// backup tool's own bookkeeping count (admin backup writes
	// admin.backup_created AFTER taking its snapshot, so the source database
	// is always one bookkeeping event ahead of its own freshest backup).
	if newerSubstantive > 0 {
		gap, archiveEvents, reference, source = newerSubstantive, archiveRaw, destinationFloor, "the destination database's own audit trail"
		knownHead = destinationFloor
	}
	// An anchor exported under a seal list the archive does not hold: the
	// archive is from before an accepted loss (or the file was altered).
	if anchors != nil && anchors.unbound != nil {
		u := anchors.unbound
		if !restoreAllowRollback {
			return rollbackCheckOutcome{}, fmt.Errorf(
				"refusing to restore: the anchor file %s (%d events through #%d) is signed with this archive's checkpoint key but under a seal list "+
					"this archive does not hold (it holds the first %d seal(s) of the trail at most) -- it was exported after an audit loss acceptance this "+
					"backup predates, so restoring it would bring back the state that acceptance replaced, or the file was altered. Pass --allow-rollback if "+
					"this is a genuine disaster-recovery restore of an intentionally older backup", u.path, u.cp.ChainedEvents, u.cp.HeadID, anchors.archiveSeals)
		}
		fmt.Printf("WARNING: --allow-rollback is in effect. The anchor file %s was exported after an audit loss acceptance this backup predates. "+
			"Recording this override to the audit trail.\n", u.path)
		printAnchorHints()
		return rollbackCheckOutcome{overrodeRollback: true, gapEvents: overrideGap(gap, archiveCP, witnessCP, found, anchors), archiveHead: archiveHead, knownHead: overrideHead(), archiveEncoded: highWaterEncoded, auditIDFloor: overrideFloor()}, nil
	}
	// D1: an anchor signed under another key version certifies a head past
	// the archive's. It cannot be authenticated here, so it neither proves a
	// rollback nor rules one out: INDETERMINATE, which a restore treats as a
	// refusal unless --allow-rollback.
	if anchors != nil && anchors.foreign != nil && headIDInt64(anchors.foreign.cp.HeadID) > archiveHead {
		fa := anchors.foreign
		if !restoreAllowRollback {
			return rollbackCheckOutcome{}, fmt.Errorf(
				"refusing to restore (INDETERMINATE): the anchor file %s, signed under the checkpoint key version %q (not this archive's %q, so it cannot be authenticated), "+
					"certifies audit event #%d, past this archive's newest event #%d -- the archive may be a rollback across a key change. Nothing was written. "+
					"Pass --allow-rollback if this is a genuine disaster-recovery restore of an intentionally older backup",
				fa.path, fa.cp.KeyVersion, anchors.keyVersion, fa.cp.HeadID, archiveHead)
		}
		fmt.Printf("WARNING: --allow-rollback is in effect. The anchor file %s, signed under the earlier checkpoint key version %q, certifies audit event #%d, "+
			"past this archive's newest event #%d. Recording this override to the audit trail. After the restore, servers read the trail not_proven while "+
			"that file stays in the directory: once the rollback is accounted for, move it out of the anchor directory and keep it as evidence.\n",
			fa.path, fa.cp.KeyVersion, fa.cp.HeadID, archiveHead)
		printAnchorHints()
		return rollbackCheckOutcome{overrodeRollback: true, gapEvents: overrideGap(gap, archiveCP, witnessCP, found, anchors), archiveHead: archiveHead, knownHead: overrideHead(), archiveEncoded: highWaterEncoded, auditIDFloor: overrideFloor()}, nil
	}
	// Sealed marks (admin audit accept-loss): a mark written under more seals
	// is newer whatever its count, because an accepted loss lowers the count.
	// An archive from before a seal this host accepted is behind (it would
	// bring back the state the seal replaced); one from after a seal the
	// witness has not seen is not.
	switch {
	case found && witnessCP.Seals > archiveCP.Seals:
		if !restoreAllowRollback {
			return rollbackCheckOutcome{}, fmt.Errorf(
				"refusing to restore: this backup was taken before audit loss acceptance #%d recorded on this host "+
					"(the archive's audit trail is under %d seal(s), this host's under %d) -- restoring it would bring back the "+
					"state that acceptance replaced and un-revoke access revoked since. Pass --allow-rollback if this is a "+
					"genuine disaster-recovery restore of an intentionally older backup", archiveCP.Seals+1, archiveCP.Seals, witnessCP.Seals)
		}
		fmt.Printf("WARNING: --allow-rollback is in effect. This backup was taken before audit loss acceptance #%d recorded "+
			"on this host. Recording this override to the audit trail.\n", archiveCP.Seals+1)
		printAnchorHints()
		return rollbackCheckOutcome{overrodeRollback: true, gapEvents: overrideGap(gap, archiveCP, witnessCP, found, anchors), archiveHead: archiveHead, knownHead: overrideHead(), archiveEncoded: highWaterEncoded, auditIDFloor: overrideFloor()}, nil
	case found && witnessCP.Seals < archiveCP.Seals:
		// The archive is newer by seal order; only the raw comparison applies.
	case found && witnessCP.ChainedEvents > archiveSigned && witnessCP.ChainedEvents-archiveSigned > gap:
		gap, archiveEvents, reference, source = witnessCP.ChainedEvents-archiveSigned, archiveSigned, witnessCP.ChainedEvents, "the witness file "+absOrSame(witnessPath)
		knownHead = headIDInt64(witnessCP.HeadID)
	}
	// The newest anchor under the archive's full seal list (an anchor under
	// an earlier one is older by seal order and never gets here).
	if anchors != nil && anchors.newest != nil {
		if a := anchors.newest.cp; a.ChainedEvents > archiveSigned && a.ChainedEvents-archiveSigned > gap {
			gap, archiveEvents, reference, source = a.ChainedEvents-archiveSigned, archiveSigned, a.ChainedEvents, "the anchor file "+anchors.newest.path
			knownHead = headIDInt64(a.HeadID)
		}
	}
	if gap == 0 {
		// Not a rollback, but a destination ahead only by bookkeeping events
		// (the freshest backup restored onto the host it came from) already
		// wrote ids past the archive's head: the restored trail must not hand
		// them out again (#5538). Only a floor; the decision is unchanged.
		return rollbackCheckOutcome{archiveEncoded: highWaterEncoded, auditIDFloor: max(destinationFloor, archiveHead)}, nil
	}
	if !restoreAllowRollback {
		return rollbackCheckOutcome{}, fmt.Errorf(
			"refusing to restore: this backup's audit trail (%d event(s)) is %d event(s) BEHIND this host's own "+
				"last known state (%d event(s)), set by %s -- restoring it would silently un-revoke any user/credential access "+
				"revoked since this backup was taken. Pass --allow-rollback if this is a genuine disaster-recovery "+
				"restore of an intentionally older backup", archiveEvents, gap, reference, source)
	}
	fmt.Printf("WARNING: --allow-rollback is in effect. This backup's audit trail (%d event(s)) is %d event(s) "+
		"behind this host's own last known state (%d event(s)), set by %s -- proceeding will silently un-revoke any "+
		"user/credential access revoked since this backup was taken. Recording this override to the audit trail.\n",
		archiveEvents, gap, reference, source)
	printAnchorHints()
	return rollbackCheckOutcome{overrodeRollback: true, gapEvents: gap, archiveHead: archiveHead, knownHead: overrideHead(), archiveEncoded: highWaterEncoded, auditIDFloor: overrideFloor()}, nil
}

// rollbackOverrideEventText is the admin.restore_rollback_override audit event
// text. It names the newest known head only when that head is newer than the
// archive's; otherwise the archive is behind by seal order alone (an audit
// loss acceptance it predates), and the event says so instead.
func rollbackOverrideEventText(c rollbackCheckOutcome) string {
	const undone = "--allow-rollback was used -- any user/credential revocation recorded after that point is undone by this restore"
	if c.knownHead > c.archiveHead {
		return fmt.Sprintf("restored a backup behind this host's last known state, which reaches through audit event #%d (archive head #%d); %s",
			c.knownHead, c.archiveHead, undone)
	}
	return fmt.Sprintf("restored a backup behind this host's last known state by seal order (an audit loss acceptance this backup predates; archive head #%d); %s",
		c.archiveHead, undone)
}

// newestKnownHeadID is the newest audit head id among the archive, the host's
// witness and the anchors (an anchor under an unheld seal list or another key
// version included). It names the head in a refusal and in the override event;
// it is not a floor, see newestAuthenticatedHeadID.
func newestKnownHeadID(archiveCP, witnessCP *auditverify.Checkpoint, witnessFound bool, anchors *restoreAnchors) uint64 {
	newest := newestAuthenticatedHeadID(archiveCP, witnessCP, witnessFound, anchors)
	if anchors != nil {
		for _, a := range []*restoreAnchorFile{anchors.unbound, anchors.foreign} {
			if a != nil {
				newest = max(newest, a.cp.HeadID)
			}
		}
	}
	return newest
}

// newestAuthenticatedHeadID is the newest audit head id among the sources
// that are authenticated against the restored key: the archive's checkpoint,
// the host's witness and the newest anchor under the archive's key and seal
// list. An anchor file under another key version (foreign) or under an unheld
// seal list (unbound) is not authenticated and a planted one can carry any
// head id, so it never sets the restored audit id floor (#6329).
func newestAuthenticatedHeadID(archiveCP, witnessCP *auditverify.Checkpoint, witnessFound bool, anchors *restoreAnchors) uint64 {
	newest := archiveCP.HeadID
	if witnessFound && witnessCP != nil {
		newest = max(newest, witnessCP.HeadID)
	}
	if anchors != nil && anchors.newest != nil {
		newest = max(newest, anchors.newest.cp.HeadID)
	}
	return newest
}

func newestKnownHead(archiveCP, witnessCP *auditverify.Checkpoint, witnessFound bool, anchors *restoreAnchors) int64 {
	return headIDInt64(newestKnownHeadID(archiveCP, witnessCP, witnessFound, anchors))
}

func newestAuthenticatedHead(archiveCP, witnessCP *auditverify.Checkpoint, witnessFound bool, anchors *restoreAnchors) int64 {
	return headIDInt64(newestAuthenticatedHeadID(archiveCP, witnessCP, witnessFound, anchors))
}

// headIDInt64 is an audit head id as an int64, clamped at math.MaxInt64.
func headIDInt64(id uint64) int64 {
	if id > uint64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(id)
}

// overrideGap is the gap an --allow-rollback override past a seal or past an
// anchor under an unheld seal list records in the audit trail: the largest of
// the destination database's own gap, the distance from the archive's head to
// the newest head the host's witness or the anchor directories know, and 1.
// Certified event counts cannot be subtracted across an accepted loss (it
// lowers them), so the distance is taken in head ids, which only grow. A
// witness or anchor under fewer seals than the archive is older than it and
// contributes nothing beyond what its smaller head id already does.
func overrideGap(gap int64, archiveCP, witnessCP *auditverify.Checkpoint, witnessFound bool, anchors *restoreAnchors) int64 {
	newest := newestKnownHeadID(archiveCP, witnessCP, witnessFound, anchors)
	if d := newest - archiveCP.HeadID; d > uint64(math.MaxInt64) {
		gap = math.MaxInt64
	} else {
		gap = max(gap, int64(d))
	}
	return max(gap, 1)
}

// readExistingDatabaseAuditEventCount opens dbPath (a SQLite file that may
// or may not exist yet) read-only and returns the raw, live MAX(id) from its
// audit_events table -- 0 when the file does not exist, is empty, or the
// table itself does not exist yet (a genuinely fresh/pre-migration database,
// not an error). This is deliberately a raw, unsigned count, not the signed
// checkpoint high-water: it needs to reflect changes made moments ago, with
// no checkpoint-interval delay, since it is read immediately before this
// exact database would be overwritten.
// rollbackBookkeepingEventTypes are audit events the admin tool itself writes
// around a backup or a refused restore; they never represent a revocation or any access change,
// so they do not make a destination "newer" than an archive.
var rollbackBookkeepingEventTypes = []string{"admin.backup_created", restoreRefusedEvent}

// destinationEventsNewerThan counts audit events in the existing destination
// database with id > archiveHead, excluding rollbackBookkeepingEventTypes.
// 0 when there is no destination database or no audit_events table.
func destinationEventsNewerThan(dbPath string, archiveHead int64) (int64, error) {
	info, statErr := os.Stat(dbPath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return 0, nil
		}
		return 0, fmt.Errorf("stat %q: %w", dbPath, statErr)
	}
	if info.Size() == 0 {
		return 0, nil
	}
	db, err := openExistingSQLiteReadOnly(dbPath)
	if err != nil {
		return 0, err
	}
	defer db.Close() //nolint:errcheck
	var n int64
	q := "SELECT COUNT(*) FROM audit_events WHERE id > ? AND event_type NOT IN (" +
		strings.TrimSuffix(strings.Repeat("?,", len(rollbackBookkeepingEventTypes)), ",") + ")"
	args := []any{archiveHead}
	for _, et := range rollbackBookkeepingEventTypes {
		args = append(args, et)
	}
	if err := db.QueryRow(q, args...).Scan(&n); err != nil { // nosemgrep: go.lang.security.audit.sqli.gosql-sqli.gosql-sqli -- q's dynamic part is only a "?,?,..." placeholder run sized off len(rollbackBookkeepingEventTypes) (a package-level literal slice); every actual value (archiveHead, et) is passed as a parameterized arg, never interpolated into q
		if strings.Contains(err.Error(), "no such table") {
			return 0, nil
		}
		return 0, fmt.Errorf("count newer audit events in %q: %w", dbPath, err)
	}
	return n, nil
}

// sqliteReadOnlyURI is the mode=ro "file:" URI of the file literally at path.
// The path is percent-escaped: unescaped, "#" or "?" ended it early (and
// dropped mode=ro, so SQLite created an empty database at the shorter path)
// and "%41" was decoded, so restore's checks read a different file than the
// one they were about to replace.
func sqliteReadOnlyURI(path string) string {
	escaped := (&url.URL{Path: path}).EscapedPath()
	if strings.HasPrefix(escaped, "//") {
		escaped = "//" + escaped // an empty authority, or SQLite reads one from the path
	}
	return (&url.URL{Scheme: "file", Opaque: escaped, RawQuery: "mode=ro"}).String()
}

// openExistingSQLiteReadOnly opens the restore target's existing SQLite
// database read-only (mode=ro), for the checks restore runs before it writes.
// Every such check must open through here.
func openExistingSQLiteReadOnly(dbPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", sqliteReadOnlyURI(dbPath))
	if err != nil {
		return nil, fmt.Errorf("open %q read-only: %w", dbPath, err)
	}
	return db, nil
}

func readExistingDatabaseAuditEventCount(dbPath string) (int64, error) {
	info, statErr := os.Stat(dbPath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return 0, nil
		}
		return 0, fmt.Errorf("stat %q: %w", dbPath, statErr)
	}
	if info.Size() == 0 {
		return 0, nil
	}

	db, err := openExistingSQLiteReadOnly(dbPath)
	if err != nil {
		return 0, err
	}
	defer db.Close() //nolint:errcheck

	var count sql.NullInt64
	if err := db.QueryRow("SELECT MAX(id) FROM audit_events").Scan(&count); err != nil {
		// A missing audit_events table (a database created but never
		// migrated) is the fresh-database case, not a hard error -- every
		// other error (a genuinely corrupt or unreadable file) is.
		if strings.Contains(err.Error(), "no such table") {
			return 0, nil
		}
		return 0, fmt.Errorf("read audit_events count from %q: %w", dbPath, err)
	}
	return count.Int64, nil
}

// verifyRestoredAudit runs the same offline audit-chain re-walk
// `admin verify-audit` exposes as a standalone command, directly against the
// just-restored database file -- never through the config's normal
// server-guard-locked path, since this restore already holds that lock for
// its own duration (see acquireDatabaseLock above; a second acquisition
// attempt on the same config would just fail).
//
// A checksum (v1) or a manifest signature (v2) only prove the archive was
// not corrupted/tampered IN TRANSIT -- this is the step in restore that can
// detect the RESTORED DATABASE was tampered with (or the source itself was,
// before backup ever ran), by re-walking its ADR-029 audit hash chain -- run
// automatically so an operator doesn't have to remember to do it by hand.
// Only a BROKEN verdict fails restore (non-zero exit); VALID and
// INDETERMINATE are both reported but do not, matching verify-audit's own
// documented semantics. Since the restore verifies the archive before install
// (restore_verify_before_install.go), this post-install check runs only for
// `--recover` of a journal an older binary wrote (VerifiedBeforeInstall unset).
func verifyRestoredAudit(cfg *config.Config, dbPath string) error {
	// In place: the restored file is server-owned, so it is not copied to
	// $TMPDIR (a full copy of the vault, and a restore that already committed
	// must not fail on a small or missing $TMPDIR).
	db, err := auditverify.OpenSQLiteReadOnlyInPlace(dbPath)
	if err != nil {
		return fmt.Errorf("open restored database for automatic verify-audit: %w", err)
	}
	defer db.Close() //nolint:errcheck
	return runVerifyRestoredAudit(cfg, db)
}

// runVerifyRestoredAudit is verifyRestoredAudit's backend-neutral core,
// shared with verifyRestoredAuditPostgres (restore_postgres.go) -- takes an
// already-opened auditverify.DB (either dialect; that package's own
// independence requirement means every query past this point is identical
// regardless of which one it is).
func runVerifyRestoredAudit(cfg *config.Config, db *auditverify.DB) error {
	var opts auditverify.Options
	if err := useConfiguredOfflineAnchor(cfg, &opts); err != nil {
		return err
	}

	// The restored key files are in place by now: derive the same KEK-derived
	// checkpoint key `admin audit export-checkpoint-key` would write, so a retention
	// gap left by a sanctioned purge authenticates (without it every database that was
	// ever purged restored as INDETERMINATE, while `admin verify-audit
	// --checkpoint-key-file` on the same data said VALID). A key that cannot be
	// derived fails the check (exit 1) unless --forensic-keyless-verify: a keyless
	// walk authenticates no checkpoint and could still read VALID (AUDIT D3).
	if key, _, kerr := deriveCheckpointKeyWith(cfg, restorePassphrase.resolve); kerr == nil {
		defer crypto.WipeBytes(key)
		opts.CheckpointKey = key
	} else if !restoreForensicKeylessVerify {
		return newExitCodeError(1, fmt.Errorf("could not derive the audit-checkpoint key to verify the restored database (%w) -- "+
			"its audit chain is not verified: do not trust this restore until 'keyorix-server admin verify-audit' passes with the key, "+
			"or run --recover again with --forensic-keyless-verify to verify without it", kerr))
	} else {
		fmt.Printf("WARNING: --forensic-keyless-verify is in effect: could not derive the audit-checkpoint key (%v); verifying without it\n", kerr)
	}

	result, err := auditverify.Verify(context.Background(), db, opts)
	if err != nil {
		return fmt.Errorf("automatic verify-audit failed to run: %w", err)
	}

	fmt.Printf("verify-audit on the restored database: %s", result.Verdict)
	if result.Reason != "" {
		fmt.Printf(" (%s)", result.Reason)
	}
	fmt.Println()

	if result.Verdict == auditverify.VerdictBroken {
		return newExitCodeError(1, fmt.Errorf(
			"the restored database failed automatic audit-chain verification (%s) -- do not trust this restore; "+
				"run 'keyorix-server admin verify-audit' directly for the full report", result.Verdict))
	}
	return nil
}

// useConfiguredOfflineAnchor loads audit.offline_anchor_path, when set, into
// opts for the automatic verify-audit runs (restore, and backup's source check).
func useConfiguredOfflineAnchor(cfg *config.Config, opts *auditverify.Options) error {
	if cfg.Audit.OfflineAnchorPath == "" {
		return nil
	}
	data, err := secretenv.ReadRegularFile("audit anchor", cfg.Audit.OfflineAnchorPath) // operator-configured path (audit.offline_anchor_path); a FIFO is refused, not waited on
	if err != nil {
		return fmt.Errorf("automatic verify-audit: read configured offline anchor %q: %w", cfg.Audit.OfflineAnchorPath, err)
	}
	bundle, err := auditverify.ParseExternalAnchorBundle(data)
	if err != nil {
		return fmt.Errorf("automatic verify-audit: parse configured offline anchor %q: %w", cfg.Audit.OfflineAnchorPath, err)
	}
	opts.ExternalAnchor = bundle
	return nil
}

// restoreKeyLock is the exclusive key-directory lock (dek.lock) a restore
// holds from before its journal check until its journal is written.
type restoreKeyLock struct {
	svc *encryption.Service
}

// Release releases the lock. Nil-safe; a no-op once released.
func (l *restoreKeyLock) Release() {
	if l != nil && l.svc != nil {
		l.svc.Shutdown()
		l.svc = nil
	}
}

// Abandon is Release for a restore refused before its journal. It keeps the
// lock file and any key directory taking the lock created, as every other key
// command leaves an empty dek.lock: unlinking dek.lock while holding it let a
// key writer that had already opened the file lock that orphan inode after the
// release while a third process created and locked a new dek.lock at the path,
// so both held "the" lock (KEY-RESTORE-TAILS-3 item 1). The directories cannot
// be removed without the file: dek.lock lives in the deepest one.
func (l *restoreKeyLock) Abandon() {
	l.Release()
}

// acquireRestoreKeyLock takes the exclusive key-directory lock after the
// database lock: the order every key writer uses (`admin init`, `encryption
// init`, `auth-encryption enable`). Those writers run without the database
// lock under --force, and their journal check cannot see a restore that has
// not written its journal yet, so before this they could generate a DEK beside
// the key set a restore was about to install (KEY-EPOCH-TAILS-1). Like theirs,
// this lock is not bypassed by --force. The restore releases it once its
// journal is written: from then on the writers' journal check refuses, and the
// restore's own steps after the install open the key directory themselves.
//
// No lock is taken when encryption is disabled (every key writer refuses
// then) or with key_dir_lock: database, where the database lock cannot be
// bypassed and is the one that serialises key writers. A missing key directory
// is created first, as the restore itself would when it installs the keys.
// --recover takes none: it starts from a journal, which the writers refuse on.
func acquireRestoreKeyLock(cfg *config.Config) (*restoreKeyLock, error) {
	enc := &cfg.Storage.Encryption
	if !enc.Enabled || enc.KeyDirLockIsDatabase() {
		return nil, nil
	}
	l := &restoreKeyLock{svc: encryption.NewService(enc, ".")}
	if err := l.svc.AcquireExclusiveKeyLock(); err != nil {
		var missing *encryption.KeyDirMissingError
		if !errors.As(err, &missing) {
			return nil, fmt.Errorf("refusing to restore: %w", encryption.WithLockContentionHint(err, "a live server or an in-progress key operation is using this key directory; stop it or wait for it to finish, then retry"))
		}
		dirs := missingDirs(missing.Dir)
		if merr := os.MkdirAll(missing.Dir, 0750); merr != nil {
			return nil, fmt.Errorf("create key directory %s: %w", missing.Dir, merr)
		}
		if err := l.svc.AcquireExclusiveKeyLock(); err != nil {
			// Only directories left empty go: the lock was never held, and one
			// holding a dek.lock another process opened is not empty.
			for _, p := range dirs {
				_ = os.Remove(p)
			}
			return nil, fmt.Errorf("refusing to restore: %w", encryption.WithLockContentionHint(err, "a live server or an in-progress key operation is using this key directory; stop it or wait for it to finish, then retry"))
		}
	}
	return l, nil
}

// missingDirs lists dir and each of its missing ancestors, deepest first.
func missingDirs(dir string) []string {
	var out []string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return out
		}
		out = append(out, d)
		if filepath.Dir(d) == d {
			return out
		}
	}
}

// expectedKeyFilePaths re-derives the CURRENT (restore-target) config's
// key-material paths via the same registry `admin backup` archives from.
// keyfiles.BackupRegistry's required entries (salt, DEK, provider wrapped-key)
// are included unconditionally regardless of whether the file currently
// exists on disk -- exactly what a fresh/empty data dir needs. Shamir share
// files are not among them: restore never writes them and needs them present
// (refuseMissingShamirShares).
func expectedKeyFilePaths(cfg *config.Config) ([]string, error) {
	specs, err := keyfiles.BackupRegistry(&cfg.Storage.Encryption, ".")
	if err != nil {
		return nil, fmt.Errorf("build key-file registry: %w", err)
	}
	paths := make([]string, len(specs))
	for i, s := range specs {
		paths[i] = s.Path
	}
	return paths, nil
}

// removeStaleSQLiteSidecars removes dbPath's WAL-mode sidecar files
// (-wal, -shm) if present. Best-effort existence-based removal: absent is
// the common/expected case (a genuinely fresh data dir), not an error.
// removeStagedSQLiteSidecars removes a staged (never live) database's
// sidecars: -wal/-shm and the migration lock file migration created for it.
func removeStagedSQLiteSidecars(stagedDB string) error {
	if err := removeStaleSQLiteSidecars(stagedDB); err != nil {
		return err
	}
	if err := os.Remove(stagedDB + ".migration.lock"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func removeStaleSQLiteSidecars(dbPath string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dbPath + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// refuseExistingKeySetManifest is refuseNonEmptyExisting for the key-set
// manifest (#2900): restore installs a new one with the key files, and
// without --overwrite-existing it is linked into place like them, which fails
// on an existing file. Refused here, before anything is staged, rather than
// at install, after the data has committed.
func refuseExistingKeySetManifest(cfg *config.Config) error {
	path, err := keySetManifestPath(cfg)
	if err != nil {
		return fmt.Errorf("key-set manifest: %w", err)
	}
	if path == "" {
		return nil
	}
	return refuseNonEmptyExisting("key-set manifest", path)
}

// refuseNonEmptyExisting is the "don't trade loud failure for silent data
// loss" guard: a missing or genuinely-empty (0-byte, e.g. `admin init
// --database` on a fresh dir) target is fine to write, but anything with
// actual content requires an explicit --overwrite-existing.
func refuseNonEmptyExisting(label, path string) error {
	if restoreOverwriteExisting {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil // does not exist (or another error writeRestoredFile will surface) -- fine to write
	}
	if info.Size() > 0 {
		return fmt.Errorf("%s %q already exists and is not empty -- restore refuses to overwrite it "+
			"(pass --overwrite-existing if you are certain, e.g. this is a genuine disaster-recovery restore; "+
			"the normal flow is restoring into a fresh/empty data dir)", label, path)
	}
	return nil
}

// writeRestoredFile atomically writes data to path -- see prepareRestoredFile
// and commitRestoredFile, which this just runs back-to-back for a single
// file. A multi-file SET (the key-material files restored together) is staged
// with prepareRestoredKeySet and installed from the restore journal instead
// (restore_commit.go).
func writeRestoredFile(path string, data []byte, restoreTS string) error {
	tmpPath, err := prepareRestoredFile(path, data)
	if err != nil {
		return err
	}
	return commitRestoredFile(path, tmpPath, restoreTS, restoreOverwriteExisting)
}

// prepareRestoredFile writes data to a temp file in path's directory and
// fsyncs it, without touching path itself -- the half of writeRestoredFile
// that can be run for an entire file SET before any of them commit (see
// prepareRestoredFileSet). On any error the temp file is removed and "" is
// returned; on success, the caller owns cleanup of the returned temp path
// (commitRestoredFile removes it as part of installing, or the caller must
// os.Remove it directly if abandoning the prepare).
func prepareRestoredFile(path string, data []byte) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return "", fmt.Errorf("create directory: %w", err)
	}

	// #nosec G304 -- path is either this config's own database path or one
	// returned by keyfiles.Registry (already SafePath-sanitized) and, for key
	// files, already matched 1:1 against the archive manifest by
	// validateKeyFileSetV2 -- never an attacker-controlled path from the archive.
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".restoring-*")
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, restoreFileMode); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("set file mode: %w", err)
	}
	return tmpPath, nil
}

// commitRestoredFile installs tmpPath (an already-written-and-fsynced temp
// file from prepareRestoredFile, in the same directory as path) at path --
// renamed (or, without --overwrite-existing, hard-linked -- see below) into
// place, then fsyncs the directory. Always writes restoreFileMode (0600),
// never whatever mode the archive's manifest recorded -- a crafted manifest
// must never be able to make a restored key/DB file group- or
// world-readable.
//
// With overwrite (--overwrite-existing), an existing file at path is renamed aside to
// "<path>.pre-restore-<restoreTS>" (never truncated or overwritten in
// place) before the new file is renamed in, so an unrecoverable mistake
// during an --overwrite-existing restore still has a way back. Without it,
// the new file is hard-linked into place instead of renamed: os.Link fails
// atomically with EEXIST if path already exists, closing the window between
// refuseNonEmptyExisting's earlier check and this write during which
// another process could have created path (os.Rename has no portable
// no-clobber option and would silently replace it).
func commitRestoredFile(path, tmpPath, restoreTS string, overwrite bool) error {
	dir := filepath.Dir(path)
	// No-op once renamed/linked into place below.
	defer os.Remove(tmpPath) //nolint:errcheck

	if overwrite {
		if _, err := os.Stat(path); err == nil {
			aside := fmt.Sprintf("%s.pre-restore-%s", path, restoreTS)
			if err := os.Rename(path, aside); err != nil {
				return fmt.Errorf("move existing %q aside to %q: %w", path, aside, err)
			}
			if err := restoreStepHook("moved-aside"); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat %q: %w", path, err)
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return fmt.Errorf("rename into place: %w", err)
		}
	} else {
		// Re-check immediately before linking (refuseNonEmptyExisting's own
		// check happened earlier, before any file in this restore was
		// written) -- a non-empty file here means something else created it
		// concurrently during this restore, not the archive being restored.
		if info, err := os.Stat(path); err == nil {
			if info.Size() > 0 {
				return fmt.Errorf("%q was created concurrently during restore and is not empty -- refusing to overwrite it", path)
			}
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove empty placeholder %q: %w", path, err)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat %q: %w", path, err)
		}
		if err := os.Link(tmpPath, path); err != nil {
			if os.IsExist(err) {
				return fmt.Errorf("%q was created concurrently during restore -- refusing to overwrite it", path)
			}
			return fmt.Errorf("link into place: %w", err)
		}
	}

	if err := fsyncDir(dir); err != nil {
		return fmt.Errorf("fsync directory %q: %w", dir, err)
	}
	return nil
}

// fsyncDir fsyncs a directory's own inode/entry list after a create, link,
// or rename within it -- otherwise the new directory entry pointing at the
// just-written, already-fsynced file can itself be lost on a crash, even
// though the file's own contents were durably synced.
func fsyncDir(dir string) error {
	// #nosec G304 -- dir is filepath.Dir() of writeRestoredFile's own path
	// argument, never attacker-controlled archive content (see that
	// function's own #nosec comment).
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck
	return d.Sync()
}

// refuseMissingShamirShares refuses a restore whose config names Shamir share
// files that are missing (or empty, or not regular files) on this host.
// `admin backup` never archives the shares (keyfiles.BackupRegistry), so the
// restored DEK can only be unwrapped with shares the holders put in place,
// as a KMS key must exist for a KMS-wrapped install. Checked before restore
// takes its locks, so a refusal leaves the target as it was.
func refuseMissingShamirShares(cfg *config.Config) error {
	shares, err := keyfiles.ShamirSharePaths(&cfg.Storage.Encryption, ".")
	if err != nil {
		return fmt.Errorf("admin restore: %w", err)
	}
	var missing []string
	for _, p := range shares {
		if fi, serr := os.Stat(p); serr != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("admin restore: %d of the %d Shamir share file(s) this config names (storage.encryption.key_provider "+
		"shamir_share_files) are missing or empty on this host: %s. Backup archives do not carry the shares, so the "+
		"restored keys open only with shares already in place (nothing was changed). Have the share holders put each "+
		"share at its configured path, then run the restore again", len(missing), len(shares), strings.Join(missing, ", "))
}

// withoutArchivedShamirShares drops the key files an archive written before
// shares were left out of backups carries for this config's Shamir shares:
// an entry at one of the configured share paths, or one the target does not
// expect (not in target) whose SHA-256 matches a share file on this host (the
// holders may keep the shares at other paths than the source host did). They
// are not installed: restore uses the shares on this host
// (refuseMissingShamirShares has checked them), and installing archived ones
// would put them back together on one disk. Each skip is logged. The signed
// manifest stays as archived. Errors only on an unsafe configured share path.
func withoutArchivedShamirShares(cfg *config.Config, keyFiles []backupfmt.KeyFileEntry, target []string) ([]backupfmt.KeyFileEntry, error) {
	shares, err := keyfiles.ShamirSharePaths(&cfg.Storage.Encryption, ".")
	if err != nil || len(shares) == 0 {
		return keyFiles, err
	}
	liveHashes := map[string]bool{}
	for _, p := range shares {
		if data, rerr := secretenv.ReadRegularFile("Shamir share", p); rerr == nil && len(data) > 0 {
			sum := sha256.Sum256(data)
			liveHashes[hex.EncodeToString(sum[:])] = true
		}
	}
	out := make([]backupfmt.KeyFileEntry, 0, len(keyFiles))
	for _, kf := range keyFiles {
		if slices.Contains(shares, kf.OriginalPath) ||
			(!slices.Contains(target, kf.OriginalPath) && liveHashes[strings.ToLower(kf.SHA256)]) {
			fmt.Fprintf(os.Stderr, "restore: not installing the archived Shamir share file %s: this archive predates backups "+
				"leaving shares out; the share on this host is used. Treat this archive as key material\n", kf.OriginalPath)
			continue
		}
		out = append(out, kf)
	}
	return out, nil
}

// printRetiredArchiveTables names each archive table this release retired
// (#2541, ADR-113) and its row count, before restore writes anything, so an
// operator restoring an old backup sees what is left behind instead of finding
// out from the final row count. The loader skips these tables
// (backupfmt.RetiredTablesIn). Prints nothing for an archive without one.
func printRetiredArchiveTables(manifest backupfmt.Manifest) {
	for _, te := range backupfmt.RetiredTablesIn(manifest) {
		fmt.Printf("Not restoring table %s (%d row(s)): this release removed it; "+
			"the legacy service-account credentials it held have not authenticated anything since v0.87.0.\n",
			te.Name, te.RowCount)
	}
}
