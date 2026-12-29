package admin

// encryption_cleanup_old_keys.go implements `keyorix-server admin encryption
// cleanup-old-keys` (INFOSEC-KEK-CLEANUP-1, REDTEAM decision D-3 (b)): after a
// `rotate-kek` the old passphrase still opens every copy of the DEK wrapped
// under the old KEK that other commands left beside the live key files
// (encryption.FindLeftoverKeyCopies). This command lists them, says which open
// with an old passphrase it is given, and removes them only with --confirm. It
// never touches a rotation staging file (*.pending), a backup archive or a
// previous database, and it lists what it cannot reach.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/securefiles"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const cleanupOldKeysCmdName = "cleanup-old-keys"

// Audit events: a removal, a dry run (a report, nothing removed) and a refusal.
const (
	cleanupOldKeysEventType        = "admin.encryption.cleanup_old_keys"
	cleanupOldKeysPreviewEventType = "admin.encryption.cleanup_old_keys_preview"
	cleanupOldKeysRefusedEventType = "admin.encryption.cleanup_old_keys_refused"
)

var (
	encCleanupOldKeysConfirm   bool
	encCleanupOldKeysOldSource crypto.PassphraseSource
)

var encCleanupOldKeysCmd = &cobra.Command{
	Use:   "cleanup-old-keys", // a literal: cmd/statemapgen reads Use only as one (cleanupOldKeysCmdName)
	Short: "List, and with --confirm remove, the key copies an old passphrase still opens after rotate-kek",
	Long: `rotate-kek re-wraps the same DEK under a new KEK. The copies other commands left
beside the live key files keep the DEK wrapped under the KEK of their time, and
after a rotate-kek they open with the OLD passphrase and yield the current DEK:
  <dek_path>.migrate-backup.*     migrate-provider
  <dek_path>.backup.*             an earlier DEK rotation (legacy)
  <dek_path>.unbound-pending-*    an interrupted rotate-kek or migrate-provider
  <key file>.pre-restore-*        admin restore --overwrite-existing

By default this command only reports: each copy, where it is, and, given the old
passphrase (--old-passphrase-file, -fd or -stdin), whether it still opens with it
and yields the current DEK. With --confirm it shreds the wrapped-DEK copies
shown to yield the current DEK (they open with the current key set, or with
the old passphrase given), and the salt and provider file copies once no
wrapped-DEK copy is kept. Every other copy is KEPT: it may hold another DEK
something is still under. Every run is recorded
in the audit chain (` + cleanupOldKeysPreviewEventType + `, ` + cleanupOldKeysEventType + `), without key material.

It refuses, for a dry run and --confirm alike, and removes nothing when:
  - --force went past the database lock on PostgreSQL (a replica may be live);
  - a rotation staging file (<dek_path>.pending, <salt_path>.pending) is present;
  - the current key set does not open with the current passphrase, or the
    database's KEK epoch is not this key set's: no record shows that a server
    starts on the rotated key set yet. Start the server once, then run this.

It never touches backup archives, previous databases (<db>.pre-restore-*) or
copies outside this host: it lists the archives and databases it knows of,
which stay readable with the passphrase of their time. Stop the server first.`,
	RunE: runEncCleanupOldKeys,
}

func init() {
	encCleanupOldKeysCmd.Flags().BoolVar(&encCleanupOldKeysConfirm, "confirm", false,
		"shred the listed copies (without it the command only reports)")
	fdFlag, fileFlag, stdinFlag := crypto.RegisterPassphraseFlags(
		encCleanupOldKeysCmd.Flags(), &encCleanupOldKeysOldSource, "old-", "old master passphrase, to test which copies still open with it")
	encCleanupOldKeysCmd.MarkFlagsMutuallyExclusive(fdFlag, fileFlag, stdinFlag)
	encryptionCmd.AddCommand(encCleanupOldKeysCmd)
}

func runEncCleanupOldKeys(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	return cleanupOldKeys(cfg, encCleanupOldKeysConfirm)
}

// cleanupOldKeysLockedHook runs once both locks are held. Tests replace it.
var cleanupOldKeysLockedHook = func() {}

// cleanupOldKeysRefusal prefixes every refusal, so each says that nothing changed.
func cleanupOldKeysRefusal(format string, a ...any) error {
	return fmt.Errorf("%s refused, nothing was removed: %s", cleanupOldKeysCmdName, fmt.Sprintf(format, a...))
}

func cleanupOldKeys(cfg *config.Config, confirm bool) error {
	enc := &cfg.Storage.Encryption
	if !enc.Enabled {
		return cleanupOldKeysRefusal("encryption is disabled in configuration")
	}
	if cfg.Storage.Type == "remote" {
		return cleanupOldKeysRefusal("it must run on the server host, against the key directory")
	}
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return cleanupOldKeysRefusal("%v", err)
	}
	oldSrc := encCleanupOldKeysOldSource
	haveOld := oldSrc.FDSet || oldSrc.FilePath != "" || oldSrc.Stdin
	if haveOld && enc.KeyProvider.Type != "" && enc.KeyProvider.Type != "password" {
		return cleanupOldKeysRefusal("--old-passphrase-* applies to the password key provider only (this one is %q)", enc.KeyProvider.Type)
	}
	if oldSrc.Stdin && encPassphraseSource.Stdin {
		return cleanupOldKeysRefusal("--old-passphrase-stdin and --passphrase-stdin cannot both read stdin")
	}
	// Passphrases first, then the locks rotate-kek holds, in its order
	// (ADMIN-ORDER-TAILS-1): the database lock, then dek.lock (no --force).
	passphraseSrc := &passphraseOnce{src: encPassphraseSource}
	defer passphraseSrc.wipe()
	if err := passphraseSrc.preloadStream(cfg); err != nil {
		return cleanupOldKeysRefusal("%v", err)
	}
	var oldPassphrase []byte
	if haveOld {
		oldSrc.Prompt = "Old master passphrase: "
		b, err := crypto.ResolvePassphrase(oldSrc, "")
		if err != nil {
			return cleanupOldKeysRefusal("%v", err)
		}
		oldPassphrase = b
		defer crypto.WipeBytes(oldPassphrase)
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "note: this refusal was not recorded to the audit chain: the exclusive database lock is not held, "+
			"and the audit write is not made without it. Nothing was removed.")
		return cleanupOldKeysRefusal("%v", err)
	}
	defer lock.Release() //nolint:errcheck
	// The same rule as a KEK change: with --force past the lock on PostgreSQL a
	// replica on another host may still be live on the key files removed here.
	if err := refuseForcedKEKChange(cfg, "admin encryption "+cleanupOldKeysCmdName); err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "%v", err)
	}
	svc := encryption.NewService(enc, ".")
	defer svc.Shutdown()
	if err := svc.AcquireExclusiveKeyLock(); err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "%v", encryption.WithLockContentionHint(err,
			"a server or a key operation such as `admin encryption rotate-kek` is using this key directory; stop it or let it finish, then run this again"))
	}
	cleanupOldKeysLockedHook()
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "%v", err)
	}
	pending, err := keyfiles.PendingRotationFiles(enc, ".")
	if err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "could not check for rotation staging files: %v", err)
	}
	if len(pending) > 0 {
		names := make([]string, len(pending))
		for i, p := range pending {
			names[i] = p.Path
		}
		return cleanupOldKeysRefused(cfg, lock != nil, "a rotation staging file is present (%s): an interrupted key operation may "+
			"still need it, and it is never removed here. Start the server once so boot settles it (a leftover salt staging file is "+
			"then removed with `admin encryption clear-stale-salt-pending`), then run this again", strings.Join(names, ", "))
	}
	// No record shows that a server started after the rotation. The closest
	// facts: the current key set opens with the current passphrase now, as a
	// server start opens it, and the database records this key set's KEK epoch
	// (the rotation's last database step is done; a lost one is completed only
	// by a server start on the new key set).
	if !svc.WrappedDEKExists() {
		return cleanupOldKeysRefused(cfg, lock != nil, "the wrapped DEK is not present")
	}
	passphrase, err := passphraseSrc.masterPassphrase(cfg)
	if err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "%v", err)
	}
	if err := svc.Initialize(passphrase); err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "the current key set does not open with the current passphrase (%v), "+
			"so a server could not start on it and the copies may be the only working key; nothing is removed", err)
	}
	if err := cleanupOldKeysEpochSettled(cfg, svc); err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "%v. Start the server once with the current key set and passphrase, then run this again", err)
	}

	copies, err := svc.FindLeftoverKeyCopies()
	if err != nil {
		return cleanupOldKeysRefused(cfg, lock != nil, "could not list the key directory: %v", err)
	}
	opensWithOld := 0
	var remove, kept []encryption.LeftoverKeyCopy
	if len(copies) == 0 {
		fmt.Println("No leftover key copies beside the live key files.")
	} else {
		fmt.Printf("%d leftover key copy(ies) beside the live key files:\n", len(copies))
		salts := []string{filepath.Clean(enc.EffectiveSaltPath())}
		for _, c := range copies {
			if c.Kind == encryption.LeftoverKEKSalt {
				salts = append(salts, c.Path)
			}
		}
		var others []encryption.LeftoverKeyCopy
		for _, c := range copies {
			fmt.Printf("  %s\n      %s of %s, left by %s\n", c.Path, c.Kind, c.Of, c.Origin)
			if c.Kind != encryption.LeftoverWrappedDEK {
				others = append(others, c)
				continue
			}
			// A wrapped-DEK copy is removed only once it is shown to yield the
			// current DEK: the live dek.key then holds the same key. Otherwise it
			// may hold another DEK something is still under (a legacy backup's
			// pre-rotation DEK, the DEK of a database a restore moved aside, a
			// moved-aside pending DEK), and shredding it could lose the only copy.
			o, err := svc.OpenLeftoverWithCurrentKEK(c)
			if err == nil && !o.Opens && passphrase != "" {
				o, err = cleanupOldKeysOpenWith(svc, c, passphrase, salts)
			}
			if err != nil {
				return cleanupOldKeysRefused(cfg, lock != nil, "%v", err)
			}
			proven := o.Opens && o.CurrentDEK
			if proven {
				fmt.Println("      opens with the CURRENT key set and yields the CURRENT DEK (a stale copy of dek.key)")
			}
			if oldPassphrase == nil {
				fmt.Println("      opens with the old passphrase: not tested (no --old-passphrase-* given)")
			} else {
				o, err := svc.OpenLeftoverWithPassphrase(c, oldPassphrase, salts)
				if err != nil {
					return cleanupOldKeysRefused(cfg, lock != nil, "%v", err)
				}
				proven = proven || (o.Opens && o.CurrentDEK)
				switch {
				case o.Opens && o.CurrentDEK:
					opensWithOld++
					fmt.Printf("      OPENS with the old passphrase (salt %s) and yields the CURRENT DEK\n", o.Salt)
				case o.Opens:
					opensWithOld++
					fmt.Printf("      OPENS with the old passphrase (salt %s) and yields an older DEK\n", o.Salt)
				default:
					fmt.Println("      does not open with the old passphrase and any salt on this host (whoever kept its salt can still open it)")
				}
			}
			if !proven {
				kept = append(kept, c)
				fmt.Println("      KEPT: not shown to yield the current DEK, so it may hold another DEK something is still under; " +
					"give the old passphrase it opens with (--old-passphrase-*), or settle it yourself (a moved-aside pending DEK: from its SECURITY log line)")
				continue
			}
			remove = append(remove, c)
		}
		// A salt or provider file copy is what opens a kept DEK copy: it stays
		// while any DEK copy stays.
		for _, c := range others {
			if len(kept) > 0 {
				fmt.Printf("  %s\n      KEPT: a wrapped-DEK copy is kept, and this %s may be what opens it\n", c.Path, c.Kind)
				kept = append(kept, c)
				continue
			}
			remove = append(remove, c)
		}
	}
	notRemoved := cleanupOldKeysNotReached(cfg)

	summary := fmt.Sprintf("%d leftover key copy(ies), %d kept", len(copies), len(kept))
	if oldPassphrase != nil {
		summary += fmt.Sprintf(", %d open(s) with the old passphrase given", opensWithOld)
	}
	summary += fmt.Sprintf(", %d archive(s) or previous database(s) listed and not touched", notRemoved)
	if !confirm {
		description := fmt.Sprintf("ran `keyorix-server admin encryption cleanup-old-keys` (dry run): %s%s; nothing was removed",
			summary, cleanupOldKeysPathList(remove))
		if err := writeAdminAuditEvent(cfg, cleanupOldKeysPreviewEventType, description, true); err != nil {
			return fmt.Errorf("%s: the report is above, but it could not be recorded in the audit chain (%s): %w",
				cleanupOldKeysCmdName, cleanupOldKeysPreviewEventType, err)
		}
		fmt.Printf("dry run: %s; nothing was removed. Run again with --confirm to shred the %d copy(ies) not kept.\n", summary, len(remove))
		return nil
	}
	if len(remove) == 0 {
		description := fmt.Sprintf("ran `keyorix-server admin encryption cleanup-old-keys --confirm`: %s; nothing to remove", summary)
		return auditAdminAction(cfg, cleanupOldKeysEventType, description)
	}
	description := fmt.Sprintf("ran `keyorix-server admin encryption cleanup-old-keys --confirm`: shredded %d copy(ies)%s; %s",
		len(remove), cleanupOldKeysPathList(remove), summary)
	if err := runAuditedAdminAction(cfg, cleanupOldKeysEventType, description, func() error {
		return removeLeftoverKeyCopies(remove)
	}); err != nil {
		if errors.Is(err, errAuditBeforeAction) {
			return cleanupOldKeysRefusal("%v", err)
		}
		return err
	}
	return nil
}

// cleanupOldKeysOpenWith tries the current passphrase with every salt on this
// host: a copy wrapped under it with a salt copy is a stale copy too.
func cleanupOldKeysOpenWith(svc *encryption.Service, c encryption.LeftoverKeyCopy, passphrase string, salts []string) (encryption.LeftoverOpening, error) {
	b := []byte(passphrase)
	defer crypto.WipeBytes(b)
	return svc.OpenLeftoverWithPassphrase(c, b, salts)
}

// cleanupOldKeysEpochSettled reads the database's KEK epoch: it must be this
// key set's (encryption.KEKChangeSettled).
func cleanupOldKeysEpochSettled(cfg *config.Config, svc *encryption.Service) error {
	own, err := svc.KEKEpoch()
	if err != nil {
		return err
	}
	if !isPostgresStorage(cfg) {
		if _, err := os.Stat(sqliteDBPath(cfg)); err != nil {
			return fmt.Errorf("the SQLite database %s is not there (%v), so no server has started on this key set", sqliteDBPath(cfg), err)
		}
	}
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		return fmt.Errorf("open the database to read its KEK epoch: %w", err)
	}
	defer closeGormDB(db)
	return encryption.KEKChangeSettled(db, own)
}

// cleanupOldKeysRefused is a refusal after the database lock, recorded in the
// audit chain where that changes nothing else: only under the exclusive lock
// (not when --force bypassed it) and on a database at this binary's schema.
// Best effort: the refusal is returned either way.
func cleanupOldKeysRefused(cfg *config.Config, locked bool, format string, a ...any) error {
	refusal := cleanupOldKeysRefusal(format, a...)
	why := ""
	if !locked {
		why = "--force bypassed the exclusive database lock, and the audit write is not made without it"
	} else if err := requireCurrentSchemaForRefusalAudit(cfg); err != nil {
		why = err.Error()
	} else if err := writeAdminAuditEvent(cfg, cleanupOldKeysRefusedEventType,
		"ran `keyorix-server admin encryption "+cleanupOldKeysCmdName+"`: refused, nothing was removed", false); err != nil {
		why = err.Error()
	}
	if why != "" {
		fmt.Fprintf(os.Stderr, "note: this refusal was not recorded to the audit chain: %s. Nothing was removed either way.\n", why)
	} else {
		fmt.Fprintf(os.Stderr, "This refusal was recorded to the audit chain (%s).\n", cleanupOldKeysRefusedEventType)
	}
	return refusal
}

// cleanupOldKeysPathList names the copies for an audit description: paths only.
func cleanupOldKeysPathList(copies []encryption.LeftoverKeyCopy) string {
	if len(copies) == 0 {
		return ""
	}
	paths := make([]string, len(copies))
	for i, c := range copies {
		paths[i] = c.Path
	}
	return " (" + strings.Join(paths, ", ") + ")"
}

// cleanupOldKeysNotReached prints what this command never touches and stays
// readable with the passphrase of its time: the archives the audit chain
// records and the previous SQLite databases a restore moved aside. It returns
// how many it listed. A failed read is printed, never a refusal: it lists, it
// does not decide.
func cleanupOldKeysNotReached(cfg *config.Config) int {
	n := 0
	fmt.Println("Not removed by this command (delete or keep them yourself):")
	if !isPostgresStorage(cfg) {
		aside, err := filepath.Glob(sqliteDBPath(cfg) + ".pre-restore-*")
		if err != nil {
			fmt.Printf("  could not list previous databases: %v\n", err)
		}
		for _, p := range aside {
			n++
			fmt.Printf("  %s\n      a previous database `admin restore --overwrite-existing` moved aside; its rows are under the DEK of its time\n", p)
		}
	}
	if db, err := storage.OpenGormDB(cfg); err != nil {
		fmt.Printf("  could not read the backup archives the audit chain records: %v\n", err)
	} else {
		defer closeGormDB(db)
		var lastRotate models.AuditEvent
		rotated := db.Where("event_type = ?", "admin.encryption.rotate_kek").Order("id desc").Limit(1).Find(&lastRotate).RowsAffected > 0
		var backups []models.AuditEvent
		if err := db.Where("event_type = ?", "admin.backup_created").Order("id").Find(&backups).Error; err != nil {
			fmt.Printf("  could not read the backup archives the audit chain records: %v\n", err)
		}
		for _, ev := range backups {
			path, _, ok := strings.Cut(strings.TrimPrefix(ev.Description, "created backup archive "), " (")
			if !ok || path == ev.Description {
				continue
			}
			n++
			where := "no longer at that path on this host (a copy elsewhere is not reached)"
			if _, err := os.Stat(path); err == nil {
				where = "still at that path"
			}
			when := "taken after the last rotate-kek: opens with the current passphrase"
			if rotated && ev.ID < lastRotate.ID {
				when = "taken BEFORE the last rotate-kek: opens with the old passphrase"
			}
			fmt.Printf("  %s (backup archive, %s)\n      %s, %s\n", path, ev.EventTime.UTC().Format("2006-01-02 15:04:05Z"), when, where)
		}
	}
	fmt.Println("  and every copy outside this host: other archives, other replicas' key directories, old Secret revisions.")
	return n
}

// removeLeftoverKeyCopies shreds each copy (a symlink is refused, never
// followed) and makes the removals durable.
func removeLeftoverKeyCopies(copies []encryption.LeftoverKeyCopy) error {
	dirs := map[string]bool{}
	for _, c := range copies {
		if err := securefiles.SecureDeleteFile(c.Path); err != nil {
			return fmt.Errorf("%s: shred %s: %w", cleanupOldKeysCmdName, c.Path, err)
		}
		fmt.Printf("shredded %s\n", c.Path)
		dirs[filepath.Dir(c.Path)] = true
	}
	for d := range dirs {
		if err := securefiles.SyncDir(d); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not fsync %s: %v; a removal may not survive a power loss\n", d, err)
		}
	}
	return nil
}
