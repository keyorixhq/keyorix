// tx_conflict.go — a PostgreSQL transaction conflict in a fenced write is a
// retryable answer, never a 500 (ACCOUNT-STATE-TAILS-2 item 1, ADR-139).
//
// PostgreSQL aborts a transaction it cannot serialize with SQLSTATE 40P01
// (deadlock_detected) or 40001 (serialization_failure). Both mean the whole
// transaction rolled back and nothing of it committed, so the same request again
// is the right answer. A grant that re-checks its actor (actorActiveFence) can
// meet either one: two grants, or a grant and a restriction, lock the same user
// and named-key rows in the fence chain and on the FK side of their inserts
// (40P01), and a server or role configured for REPEATABLE READ or SERIALIZABLE
// turns a lock on a row changed since the snapshot, or the commit itself, into
// 40001.
//
// Before this, only the actor fence's own lock (requireActorActiveInTx) answered
// it as retryable. The same abort on the chain's other locks (lockUserRowsOn,
// lockNamedKeysInTxOn), on a write, or at commit came back as a plain error, and
// the transports answered it 500. Every fence caller now passes its
// transaction's error through txConflictFault, and the lock helpers map it too,
// so a conflict becomes the storageReadFault that the transports answer 503 +
// Retry-After (gRPC Unavailable).
package core

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	sqlstateSerializationFailure = "40001"
	sqlstateDeadlockDetected     = "40P01"
)

// isTxConflict reports whether err carries a PostgreSQL 40P01 or 40001: the
// transaction was rolled back because it could not be serialized.
func isTxConflict(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && (pgErr.Code == sqlstateDeadlockDetected || pgErr.Code == sqlstateSerializationFailure)
}

// txConflictFault returns err as a retryable storageReadFault when it is a
// transaction conflict (isTxConflict) not already classified as one. Any other
// error, nil included, is returned unchanged.
func txConflictFault(err error) error {
	if err == nil || IsStorageReadUnavailable(err) || !isTxConflict(err) {
		return err
	}
	return &storageReadFault{cause: err}
}
