// purge.go — retention purge of soft-deleted records (ADR-032).
package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// PurgeResult reports how many soft-deleted rows each entity purge removed.
type PurgeResult struct {
	Users        int64 `json:"users"`
	Projects     int64 `json:"projects"`
	Environments int64 `json:"environments"`
	Secrets      int64 `json:"secrets"`
}

// Total is the combined count of purged rows.
func (r PurgeResult) Total() int64 {
	return r.Users + r.Projects + r.Environments + r.Secrets
}

// PurgeExpiredSoftDeletes hard-deletes every soft-deleted user, project, and
// environment whose deleted_at predates `before`. Each top-level entity is purged
// independently on its own deleted_at; a purged secret additionally cascades to its
// ciphertext-bearing version rows (which carry no deleted_at of their own), so the
// secret value is truly destroyed and not left recoverable. When anything was removed
// it emits one system-actored `data.purged` audit event with the counts. Errors on
// individual entities are collected but do not abort the others.
func (c *KeyorixCore) PurgeExpiredSoftDeletes(ctx context.Context, before time.Time) (*PurgeResult, error) {
	// #G21: the legal-hold check and all four deletes below run inside ONE
	// transaction — previously the guard was checked once, then four SEPARATE,
	// unsynchronized delete calls followed, leaving a window across all four
	// where PlaceLegalHold could commit in between (irreversible spoliation,
	// ISO A.5.34). SQLite's single-writer model means this transaction holds an
	// exclusive write lock for its whole duration, so a concurrent
	// PlaceLegalHold's INSERT cannot land partway through.
	//
	// Partial success: every Purge*Before step runs in its OWN nested
	// transaction (step below: a SAVEPOINT inside this one), so a step that fails rolls back
	// to its savepoint and leaves this transaction usable. That matters on
	// PostgreSQL, where a bare failed statement aborts the whole transaction: the
	// later steps would fail too and the COMMIT would become a ROLLBACK, losing the
	// steps that had succeeded. The steps are independent, so a failure is
	// recorded (the first error is returned) and the remaining steps still run.
	// A failed step contributes 0 to the result (record zeroes it even if a
	// storage implementation returned a count with its error); the result is
	// returned only once this transaction committed, so it counts only rows that
	// are really gone.
	res := &PurgeResult{}
	var firstErr error
	// step runs one Purge*Before call in its own nested transaction (#4969),
	// opened here in core as the account-state revocations do, so the savepoint
	// does not depend on the storage implementation opening one itself: a step
	// that fails at the database rolls back to it and this transaction stays
	// usable. Without it, on PostgreSQL the failed step aborted the whole
	// transaction, the commit became a rollback and the caller got "audit
	// unavailable" instead of the step's own error.
	step := func(tx storage.Storage, purge func(storage.Storage) (int64, error)) int64 {
		var n int64
		err := tx.WithTransaction(ctx, func(sp storage.Storage) error {
			var perr error
			n, perr = purge(sp)
			return perr
		})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return 0
		}
		return n
	}

	//
	// #4718: the data.purged row is written through the same transaction, last
	// (withAuditedMutation, fail closed): a purge that removed records commits
	// with its row or not at all. A purge that removed nothing writes no row and
	// commits nothing (errNothingRemoved). A failed step contributes 0, so the row
	// counts only rows that are really gone.
	txErr := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		hold, err := tx.GetActiveLegalHold(ctx)
		if err != nil {
			return fmt.Errorf("refusing to purge: could not confirm legal-hold status: %w", err)
		}
		if hold != nil {
			return fmt.Errorf("refusing to purge: a deployment-wide legal hold is active")
		}
		res.Users = step(tx, func(sp storage.Storage) (int64, error) { return sp.PurgeDeletedUsersBefore(ctx, before) })
		res.Projects = step(tx, func(sp storage.Storage) (int64, error) { return sp.PurgeDeletedProjectsBefore(ctx, before) })
		res.Environments = step(tx, func(sp storage.Storage) (int64, error) { return sp.PurgeDeletedEnvironmentsBefore(ctx, before) })
		res.Secrets = step(tx, func(sp storage.Storage) (int64, error) { return sp.PurgeDeletedSecretsBefore(ctx, before) })
		if res.Total() == 0 {
			return errNothingRemoved
		}
		sysCtx := WithActorType(ctx, ActorTypeSystem)
		c.writeAuditEventFullOn(sysCtx, tgt, "data.purged", nil, nil, nil, "",
			fmt.Sprintf("retention purge removed %d soft-deleted records (users=%d, projects=%d, environments=%d, secrets=%d) older than %s",
				res.Total(), res.Users, res.Projects, res.Environments, res.Secrets, before.UTC().Format(time.RFC3339)))
		return nil
	})
	if errors.Is(txErr, errNothingRemoved) {
		return &PurgeResult{}, firstErr
	}
	if txErr != nil {
		return &PurgeResult{}, txErr
	}
	return res, firstErr
}

// errNothingRemoved ends a retention purge's audited transaction that removed
// nothing: there is no row to write, so withAuditedMutation would refuse the
// commit, and there is nothing to commit. Callers read it as success.
var errNothingRemoved = errors.New("retention purge removed nothing")
