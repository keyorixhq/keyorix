package admin

// restore_verify_before_install.go: `admin restore` verifies the archive's
// audit chain inside its own load transaction, before anything is installed,
// and refuses a BROKEN chain (AUDIT D3, 2026-12-25). Until then the restore
// installed the archive and ran verify-audit afterwards, so a BROKEN restore
// exited 1 with the tampered database already in place.
//
// The verification reads the rows the transaction has just loaded (PostgreSQL:
// the target database inside the one load transaction; SQLite: the staged
// file), under the checkpoint key unwrapped from the archive's own key files,
// the key that will be installed with it. A refusal returns from the
// transaction: PostgreSQL rolls the load back, SQLite removes the staged file,
// and the live database and key files stay exactly as they were.
//
// A check without the checkpoint key (keyless) is refused as well, unless
// --forensic-keyless-verify is given (ASBUILT-1 decision 2(a)): that flag
// covers only "the checkpoint key could not be derived". An archive that holds
// no signed checkpoint at all is a property of the archive, not of the
// operator's keys: its INDETERMINATE verdict is printed and does not refuse.

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
)

// restoreForensicKeylessVerify is --forensic-keyless-verify.
var restoreForensicKeylessVerify bool

// Audit events of the opt-out flags, written from the journal after the
// commit (recordRestoreEvents), like admin.restore_rollback_override.
const (
	restoreForensicKeylessEvent = "admin.restore_forensic_keyless_verify"
	restoreCredentialsKeptEvent = "admin.restore_credentials_kept"
)

// forensicKeylessEventText is the admin.restore_forensic_keyless_verify text.
const forensicKeylessEventText = "--forensic-keyless-verify was used -- the audit-checkpoint key could not be derived, so the restored " +
	"audit chain was verified without it: checkpoint signatures, retention anchors and seal records were not authenticated"

func init() {
	restoreCmd.Flags().BoolVar(&restoreForensicKeylessVerify, "forensic-keyless-verify", false,
		"Restore even though the audit-checkpoint key cannot be derived, verifying the archive's audit chain without it (forensic use; recorded in the audit trail; a BROKEN chain is still refused)")
}

// restoreChainRefusal is the error a refused pre-install verification
// returns, so the caller can record the refusal under its own class.
type restoreChainRefusal struct{ msg string }

func (e *restoreChainRefusal) Error() string { return e.msg }

// isRestoreChainRefusal reports whether err carries a restoreChainRefusal.
func isRestoreChainRefusal(err error) bool {
	var r *restoreChainRefusal
	return errors.As(err, &r)
}

// verifyAndEndCredentialsInLoad is the load transaction's step after the
// archive's rows are in: verify their audit chain, then end the credentials
// they carry (restore_end_credentials.go). Either failing rolls the load back.
func verifyAndEndCredentialsInLoad(tx *gorm.DB, cfg *config.Config, backend auditverify.Backend, ckptKey []byte) error {
	if _, err := verifyArchiveChainInTx(tx, backend, cfg, ckptKey); err != nil {
		return err
	}
	return endOrKeepRestoredCredentials(tx)
}

// restoreVerifySavepoint brackets the pre-install walk inside the load.
const restoreVerifySavepoint = "keyorix_restore_verify"

// verifyArchiveChainInTx is verifyArchiveChainBeforeInstall on tx, inside a
// savepoint it rolls back to afterwards. The walk only reads, so the rollback
// discards nothing; it is there because auditverify tolerates a failed read
// (the owed-break-glass probe of break_glass_activations, on a schema without
// that table), and on PostgreSQL one failed statement aborts the whole
// transaction: without the savepoint a tolerated probe would turn the load's
// COMMIT into a rollback.
func verifyArchiveChainInTx(tx *gorm.DB, backend auditverify.Backend, cfg *config.Config, ckptKey []byte) (bool, error) {
	if err := tx.SavePoint(restoreVerifySavepoint).Error; err != nil {
		return false, fmt.Errorf("verify the archive's audit chain before install: %w", err)
	}
	keyless, err := verifyArchiveChainBeforeInstall(tx.Statement.Context, tx.Statement.ConnPool, backend, cfg, ckptKey)
	if rerr := tx.RollbackTo(restoreVerifySavepoint).Error; rerr != nil && err == nil {
		err = fmt.Errorf("verify the archive's audit chain before install: %w", rerr)
	}
	return keyless, err
}

// verifyArchiveChainBeforeInstall runs the verify-audit walk through q (the
// load transaction) under ckptKey and cfg's offline anchor, prints the
// verdict, and refuses BROKEN, and a keyless check without
// --forensic-keyless-verify. keyless reports that the walk ran without a key.
func verifyArchiveChainBeforeInstall(ctx context.Context, q auditverify.Querier, backend auditverify.Backend, cfg *config.Config, ckptKey []byte) (keyless bool, err error) {
	if len(ckptKey) == 0 {
		if !restoreForensicKeylessVerify {
			return false, &restoreChainRefusal{msg: "refusing to restore: the audit-checkpoint key could not be derived, so the archive's " +
				"audit chain cannot be verified before install (checkpoint signatures, retention anchors and seal records would go " +
				"unauthenticated) -- nothing was installed. Pass --forensic-keyless-verify to restore anyway with a keyless check " +
				"(recorded in the audit trail)"}
		}
		keyless = true
		fmt.Println("WARNING: --forensic-keyless-verify is in effect: the audit-checkpoint key could not be derived, so the archive's " +
			"audit chain is verified without it. Recording this to the audit trail.")
	}
	opts := auditverify.Options{CheckpointKey: ckptKey}
	if err := useConfiguredOfflineAnchor(cfg, &opts); err != nil {
		return keyless, err
	}
	result, err := auditverify.Verify(ctx, auditverify.OnQuerier(q, backend), opts)
	if err != nil {
		return keyless, fmt.Errorf("verify the archive's audit chain before install: %w", err)
	}
	// The line drills and scripts grep for ("...restored database: VALID");
	// the rows it reads are the restored ones, not yet committed.
	fmt.Printf("verify-audit on the restored database: %s", result.Verdict)
	if keyless {
		fmt.Print(" [keyless]")
	}
	if result.Reason != "" {
		fmt.Printf(" (%s)", result.Reason)
	}
	fmt.Println(" -- checked before install")
	if result.Verdict == auditverify.VerdictBroken {
		return keyless, &restoreChainRefusal{msg: fmt.Sprintf("refusing to restore: the archive's audit chain is BROKEN (%s) -- "+
			"nothing was installed; the archive holds audit rows that were changed or removed after they were written. "+
			"Restore an earlier backup; 'keyorix-server admin verify-audit' on the database the backup was taken from gives the full report",
			result.Reason)}
	}
	return keyless, nil
}
