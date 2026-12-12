package admin

// admin_audit_failclosed.go: the audit writes of state-changing admin commands
// whose record must not be lost (#4720). The best-effort recordAdminAction is
// gone: its last caller, `admin audit export-checkpoint`, moved to
// runAuditedAdminAction (AUDIT-EXPORT-WRAP-1), so no admin command reports
// success with its audit row missing.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// adminAuditStorage wraps the storage every admin_cli audit event of this file
// is written through. Identity in production; tests wrap
// it in a faultstorage.FaultyStorage to simulate an audit outage.
var adminAuditStorage = func(st corestorage.Storage) corestorage.Storage { return st }

// writeAdminAuditEvent appends one admin_cli audit event through a freshly
// opened storage (the factory migrates a database that needs it) and returns
// the write's error.
func writeAdminAuditEvent(cfg *config.Config, eventType, description string, success bool) error {
	st, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		return fmt.Errorf("database not usable: %w", err)
	}
	defer closeStorage(st)
	ok := success
	// audit-direct-ok: hardcodes ActorType adminActorType ("admin_cli") and never sets UserID --
	// a host-side `keyorix-server admin` CLI action with no HTTP/gRPC request context to derive a
	// machine identity from (ADR-108 §B: no admin command starts a network listener), so never
	// machine-identity-typed.
	return adminAuditStorage(st).LogAuditEvent(context.Background(), &models.AuditEvent{
		EventType:   eventType,
		Description: withLockBypassNote(description),
		Success:     &ok,
		ActorType:   adminActorType,
		EventTime:   time.Now(),
	})
}

// auditAdminAction records an action that has already happened and whose
// record must not be lost: the write error is returned (the command exits
// non-zero), never downgraded to a printed note. The caller keeps
// whatever makes the step retryable (the restore journal) until it returns nil.
// description is printed only once it is recorded.
func auditAdminAction(cfg *config.Config, eventType, description string) error {
	if err := writeAdminAuditEvent(cfg, eventType, description, true); err != nil {
		return fmt.Errorf("could not write the %s audit event: %w", eventType, err)
	}
	fmt.Println(description)
	return nil
}

// adminActionFailedNote ends the description of an eventType+"_failed" row. It names no cause:
// the action's error can quote a DSN, a row value or input, and an audit row is read by
// auditors and forwarded to SIEMs (INV-CORE-audit-description-no-external-error-text). The
// caller returns the error, which the command prints on the operator's console.
const adminActionFailedNote = " -- FAILED: the action returned an error (the cause is on the operator's console)"

// errAuditBeforeAction is the refusal runAuditedAdminAction returns when the
// audit event it writes before the action could not be written.
var errAuditBeforeAction = errors.New("nothing was changed: the audit event could not be written before the action")

// runAuditedAdminAction is the audit-first shape (clear-login-lockout's,
// #2956) for a command whose action can follow its audit event: eventType is
// written BEFORE action runs, and an audit outage refuses the command with
// nothing changed. If action then fails, eventType+"_failed" is appended so the
// chain does not claim an action that did not happen. That failure event is
// the remainder this ordering cannot close and stays best effort: the operator
// already gets action's error, and a second audit fault must not mask the first
// (TestRunAuditedAdminAction_FailureEventIsBestEffort pins it).
//
// Where the deployment has no audit chain yet (adminAuditChainExists), writing
// first would create the database (a SQLite file, a PostgreSQL schema) before
// the action had a chance to refuse, leaving an empty database behind a refused
// command (ATOMIC-OWED-1). There the action runs first and its event is written
// after it with auditAdminAction: a failed write still exits non-zero.
func runAuditedAdminAction(cfg *config.Config, eventType, description string, action func() error) error {
	exists, err := adminAuditChainExists(cfg)
	if err != nil {
		return fmt.Errorf("%s -- nothing was changed: cannot tell whether the database has an audit chain to record it in: %w", description, err)
	}
	if !exists {
		if err := action(); err != nil {
			return err
		}
		if err := auditAdminAction(cfg, eventType, description); err != nil {
			return fmt.Errorf("%s completed, but it is not recorded in the audit chain: %w", description, err)
		}
		return nil
	}
	if err := writeAdminAuditEvent(cfg, eventType, description, true); err != nil {
		return fmt.Errorf("%w (%s): %w", errAuditBeforeAction, eventType, err)
	}
	if err := action(); err != nil {
		if aerr := writeAdminAuditEvent(cfg, eventType+"_failed", description+adminActionFailedNote, false); aerr != nil {
			return fmt.Errorf("%w (and the %s_failed audit event could not be written: %v)", err, eventType, aerr)
		}
		return err
	}
	fmt.Println(description)
	return nil
}

// runEncryptionopsAuditedAction is runAuditedAdminAction for an action in
// internal/encryptionops: the action writes eventType itself, through
// encryptionops.WithAuditFirst, once its own refusal checks have passed and
// before its first write. A command encryptionops refuses (wrong passphrase, a
// live server holding the key lock, missing keys, an unresolved restore) so
// leaves no row at all, where runAuditedAdminAction left the event and its
// `_failed` row for an action that never started. An audit outage still
// refuses the command with nothing changed, and a failure after the write still
// appends eventType+"_failed" (best effort, as in runAuditedAdminAction).
//
// Every encryptionops operation calls the write on each path that returns nil;
// should one ever return nil without it, the event is written after it with
// auditAdminAction, so the record is never lost. Without an audit chain yet the
// shape is runAuditedAdminAction's: the action first, then a strict write.
func runEncryptionopsAuditedAction(cfg *config.Config, eventType, description string, action func(opts ...encryptionops.Option) error) error {
	exists, err := adminAuditChainExists(cfg)
	if err != nil {
		return fmt.Errorf("%s -- nothing was changed: cannot tell whether the database has an audit chain to record it in: %w", description, err)
	}
	if !exists {
		return runAuditedAdminAction(cfg, eventType, description, func() error { return action() })
	}
	written := false
	auditFirst := encryptionops.WithAuditFirst(func() error {
		if err := writeAdminAuditEvent(cfg, eventType, description, true); err != nil {
			return fmt.Errorf("%w (%s): %w", errAuditBeforeAction, eventType, err)
		}
		written = true
		return nil
	})
	if err := action(auditFirst); err != nil {
		if !written {
			return err // refused before its first write, or the audit write itself failed: nothing changed
		}
		if aerr := writeAdminAuditEvent(cfg, eventType+"_failed", description+adminActionFailedNote, false); aerr != nil {
			return fmt.Errorf("%w (and the %s_failed audit event could not be written: %v)", err, eventType, aerr)
		}
		return err
	}
	if !written {
		if err := auditAdminAction(cfg, eventType, description); err != nil {
			return fmt.Errorf("%s completed, but it is not recorded in the audit chain: %w", description, err)
		}
		return nil
	}
	fmt.Println(description)
	return nil
}

// adminAuditChainExists reports whether cfg's database already exists with its
// schema, so an audit write would not create it: the SQLite file is present, or
// the PostgreSQL database has the audit_events table. Remote storage has no
// local chain.
func adminAuditChainExists(cfg *config.Config) (bool, error) {
	switch {
	case isPostgresStorage(cfg):
		return databaseHasAuditSchema(cfg)
	case cfg.Storage.Type == "remote":
		return false, nil
	}
	if _, err := os.Stat(sqliteDBPath(cfg)); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
