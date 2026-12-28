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
// individual entities are collected (each named by its entity) but do not abort the
// others.
func (c *KeyorixCore) PurgeExpiredSoftDeletes(ctx context.Context, before time.Time) (*PurgeResult, error) {
	// #G21: the legal-hold check and all four deletes below run inside ONE
	// transaction — previously the guard was checked once, then four SEPARATE,
	// unsynchronized delete calls followed, leaving a window across all four
	// where PlaceLegalHold could commit in between (irreversible spoliation,
	// ISO A.5.34). SQLite's single-writer model means this transaction holds an
	// exclusive write lock for its whole duration, so a concurrent
	// PlaceLegalHold's INSERT cannot land partway through. On PostgreSQL (READ
	// COMMITTED) the transaction alone orders nothing: a hold committed after the
	// check went unseen and the deletes ran (LEGALHOLD-PURGE-LOCK-1), so the check
	// takes legalHoldLockKey first, as PlaceLegalHold does (refuseUnderLegalHoldInTx).
	//
	// Partial success: every Purge*Before step runs in its OWN nested
	// transaction (tx.WithTransaction: a SAVEPOINT inside this one), so a step
	// that fails rolls back to its savepoint and leaves this transaction usable.
	// That matters on PostgreSQL, where a failed statement aborts the whole
	// transaction: without it the later steps failed too, the data.purged row
	// could not be written, and the call reported "audit unavailable" instead of
	// the step's own error, losing the steps that had succeeded (#4969). The steps
	// are independent, so a failure is recorded under the step's name (every
	// failed step is returned, joined) and the remaining steps still run. A
	// failed step contributes 0 to the result; the result is returned only once
	// this transaction committed, so it counts only rows that are really gone.
	//
	// #4718: the data.purged row is written through the same transaction, last
	// (withAuditedMutation, fail closed): a purge that removed records commits
	// with its row or not at all. A purge that removed nothing writes no row and
	// commits nothing (errNothingRemoved).
	var res *PurgeResult
	var stepErrs []error
	txErr := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		res, stepErrs = &PurgeResult{}, nil
		if err := refuseUnderLegalHoldInTx(ctx, tx); err != nil {
			return err
		}
		step := func(name string, purge func(storage.Storage) (int64, error)) int64 {
			var n int64
			if err := tx.WithTransaction(ctx, func(st storage.Storage) error {
				var perr error
				n, perr = purge(st)
				return perr
			}); err != nil {
				stepErrs = append(stepErrs, fmt.Errorf("purge of soft-deleted %s failed: %w", name, err))
				return 0
			}
			return n
		}
		res.Users = step("users", func(st storage.Storage) (int64, error) { return st.PurgeDeletedUsersBefore(ctx, before) })
		res.Projects = step("projects", func(st storage.Storage) (int64, error) { return st.PurgeDeletedProjectsBefore(ctx, before) })
		// Secrets before environments (ENV-PURGE-REFS-1): any secret node holds its
		// environment back from the purge, so the secrets that reached their date in
		// this run must be gone first for their environment to go in the same run.
		res.Secrets = step("secrets", func(st storage.Storage) (int64, error) { return st.PurgeDeletedSecretsBefore(ctx, before) })
		res.Environments = step("environments", func(st storage.Storage) (int64, error) { return st.PurgeDeletedEnvironmentsBefore(ctx, before) })
		if res.Total() == 0 {
			return errNothingRemoved
		}
		sysCtx := WithActorType(ctx, ActorTypeSystem)
		c.writeAuditEventFullOn(sysCtx, tgt, "data.purged", nil, nil, nil, "",
			fmt.Sprintf("retention purge removed %d soft-deleted records (users=%d, projects=%d, environments=%d, secrets=%d) older than %s",
				res.Total(), res.Users, res.Projects, res.Environments, res.Secrets, before.UTC().Format(time.RFC3339)))
		return nil
	})
	stepErr := errors.Join(stepErrs...)
	if errors.Is(txErr, errNothingRemoved) {
		return &PurgeResult{}, stepErr
	}
	if txErr != nil {
		return &PurgeResult{}, txErr
	}
	return res, stepErr
}

// errNothingRemoved ends a retention purge's audited transaction that removed
// nothing: there is no row to write, so withAuditedMutation would refuse the
// commit, and there is nothing to commit. Callers read it as success.
var errNothingRemoved = errors.New("retention purge removed nothing")
