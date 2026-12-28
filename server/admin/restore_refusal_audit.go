package admin

// restore_refusal_audit.go: a refused `admin restore` leaves a trace (#5332).
//
// A restore refused after its archive was opened (an unsupported format, an
// unsafe or corrupt entry, a failed preflight, a key unwrap or signature
// failure, a newer rotation protocol, the rollback protection, a BROKEN or
// keyless audit chain found by the pre-install verification) appends one
// admin.restore_refused event to the target's audit chain, through the same
// admin_cli write every other admin event uses (writeAdminAuditEvent). Where
// the target has no audit chain to append to (a fresh SQLite path, an empty
// PostgreSQL database: the usual restore target), or the write fails, the
// refusal is not written anywhere else: creating a database just to hold it
// would leave one behind a refused command (ATOMIC-OWED-1). The fallback is
// one line on stderr, the same fields, saying it is not in the audit chain.
//
// The refusals of the target itself (a non-empty or populated target, a
// newer recorded protocol, key files present, an anchor directory) run before
// the archive is extracted and promise a byte-identical target, so they write
// nothing. The refusal error is returned unchanged either way: the record is
// evidence, never a reason to report the refusal differently.

import (
	"errors"
	"fmt"
	"os"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// restoreRefusedEvent is the audit event type of a refused restore. A
// rollbackBookkeepingEventTypes entry: it never makes a destination newer than
// an archive.
const restoreRefusedEvent = "admin.restore_refused"

// Reason classes of restoreRefusedEvent. The row's description is built from
// these constants and the host name only, never from the refusal's error text,
// which can quote a path, a DSN or archive content
// (INV-CORE-audit-description-no-external-error-text).
const (
	restoreRefusalFormatVersion     = "format-version"      // retired v1 or unknown format_version
	restoreRefusalArchiveUnreadable = "archive-unreadable"  // not an archive, unsafe entry (tar-slip), checksum or size limit
	restoreRefusalPreflight         = "preflight"           // free space, backend, schema epoch, key-file set
	restoreRefusalKeyUnwrap         = "key-unwrap"          // the archive's keys do not open with this passphrase/KEK
	restoreRefusalSignature         = "signature"           // manifest signature invalid
	restoreRefusalRotationProtocol  = "rotation-protocol"   // the archive records a newer DEK rotation protocol
	restoreRefusalRollback          = "rollback-protection" // seal records, anchors, witness, destination audit trail
	restoreRefusalAuditChain        = "audit-chain"         // the archive's audit chain verifies BROKEN, or a keyless check without --forensic-keyless-verify
)

// restoreRefusalHost names the host in the record.
func restoreRefusalHost() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

// recordRestoreRefusal records refusal (class is one of the constants above)
// and returns refusal unchanged.
func recordRestoreRefusal(cfg *config.Config, class string, refusal error) error {
	host := restoreRefusalHost()
	desc := fmt.Sprintf("admin restore refused (%s) on host %s: nothing was restored", class, host)
	exists, why := restoreRefusalChainExists(cfg)
	if exists {
		err := writeAdminAuditEvent(cfg, restoreRefusedEvent, desc, false)
		if err == nil {
			return refusal
		}
		why = fmt.Sprintf("the audit write failed: %v", err)
	}
	fmt.Fprintf(os.Stderr, "%s class=%s host=%s: not recorded in the audit chain (%s); this line is the only record of the refusal\n",
		restoreRefusedEvent, class, host, why)
	return refusal
}

// restoreRefusalChainExists reports whether the target already has an audit
// chain the refusal can be appended to without creating or migrating a
// database: a non-empty SQLite file with an audit_events table, or a
// PostgreSQL database with the audit schema. why says what is missing.
func restoreRefusalChainExists(cfg *config.Config) (exists bool, why string) {
	if isPostgresStorage(cfg) {
		ok, err := databaseHasAuditSchema(cfg)
		switch {
		case err != nil:
			return false, fmt.Sprintf("the target database could not be read: %v", err)
		case !ok:
			return false, "the target database has no audit chain yet"
		}
		return true, ""
	}
	dbPath := cfg.Storage.Database.Path
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	dbFile, isRealFile := sqlitepath.DatabaseFile(dbPath)
	if !isRealFile {
		return false, "there is no target database yet"
	}
	info, err := os.Stat(dbFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, "there is no target database yet"
	case err != nil:
		return false, fmt.Sprintf("the target database could not be read: %v", err)
	case info.Size() == 0:
		return false, "the target database is empty"
	}
	db, err := openExistingSQLiteReadOnly(dbFile)
	if err != nil {
		return false, fmt.Sprintf("the target database could not be read: %v", err)
	}
	defer db.Close() //nolint:errcheck
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'").Scan(&n); err != nil {
		return false, fmt.Sprintf("the target database could not be read: %v", err)
	}
	if n == 0 {
		return false, "the target database has no audit chain yet"
	}
	return true, ""
}
