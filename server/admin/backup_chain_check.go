package admin

// backup_chain_check.go: `admin backup` verifies the source database's audit
// chain before it writes the archive (TRIAGE-3 T09, Andrei's option b,
// 2026-12-04). A BROKEN chain stays a warning and the backup is taken, as
// before (exit 0); --require-valid-chain refuses unless the verdict is VALID.

import (
	"context"
	"fmt"
	"os"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
)

// backupRequireValidChain is --require-valid-chain.
var backupRequireValidChain bool

// checkBackupSourceChain runs the verify-audit walk over the source database
// with ckptKey (the checkpoint key of the KEK the backup just unwrapped) and
// the configured offline anchor. It is called before the archive file is
// created, so a refusal leaves nothing behind. On PostgreSQL it reads through
// its own connection, not the backup's snapshot: a live server may append
// events in between, which only lengthens the chain the archive holds.
func checkBackupSourceChain(cfg *config.Config, ckptKey []byte) error {
	fmt.Println("Verifying the source database's audit chain...")
	result, err := verifyBackupSourceChain(cfg, ckptKey)
	if err != nil {
		if backupRequireValidChain {
			return fmt.Errorf("refusing the backup (--require-valid-chain): the source database's audit chain could not be verified: %w -- "+
				"no archive was written", err)
		}
		fmt.Fprintf(os.Stderr, "WARNING: the source database's audit chain could not be verified (%v); the backup is taken anyway. "+
			"Pass --require-valid-chain to refuse instead.\n", err)
		return nil
	}
	verdict := string(result.Verdict)
	if result.Reason != "" {
		verdict += " (" + result.Reason + ")"
	}
	fmt.Printf("verify-audit on the source database: %s\n", verdict)
	switch {
	case result.Verdict == auditverify.VerdictValid:
		return nil
	case backupRequireValidChain:
		return fmt.Errorf("refusing the backup (--require-valid-chain): verify-audit on the source database says %s, not VALID -- "+
			"no archive was written; run 'keyorix-server admin verify-audit' for the full report", result.Verdict)
	case result.Verdict == auditverify.VerdictBroken:
		fmt.Fprintf(os.Stderr, "WARNING: the source database's audit chain is BROKEN (%s). The backup is taken anyway and restores into a "+
			"database whose chain is BROKEN. Run 'keyorix-server admin verify-audit' for the full report; pass --require-valid-chain "+
			"to refuse such a backup.\n", result.Reason)
	}
	return nil
}

func verifyBackupSourceChain(cfg *config.Config, ckptKey []byte) (*auditverify.Result, error) {
	var db *auditverify.DB
	var err error
	if isPostgresStorage(cfg) {
		cc, cerr := config.ResolvePostgresConnConfig(&cfg.Storage.Database)
		if cerr != nil {
			return nil, fmt.Errorf("open the source database: %w", cerr)
		}
		db, err = auditverify.OpenPostgresConfig(cc)
	} else {
		dbPath := cfg.Storage.Database.Path
		if dbPath == "" {
			dbPath = "./secrets.db"
		}
		// In place and read-only: the backup holds the database lock, and the
		// file is server-owned (no copy of the vault to $TMPDIR).
		db, err = auditverify.OpenSQLiteReadOnlyInPlace(dbPath)
	}
	if err != nil {
		return nil, fmt.Errorf("open the source database: %w", err)
	}
	defer db.Close() //nolint:errcheck
	opts := auditverify.Options{CheckpointKey: ckptKey}
	if err := useConfiguredOfflineAnchor(cfg, &opts); err != nil {
		return nil, err
	}
	return auditverify.Verify(context.Background(), db, opts)
}
