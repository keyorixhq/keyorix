package core

// ACCOUNT-STATE-TAILS-2 item 1: PostgreSQL ends a transaction it cannot
// serialize with SQLSTATE 40P01 (deadlock_detected: two grants, or a grant and a
// restriction, waiting on each other's rows) or 40001 (serialization_failure: a
// server or role configured for REPEATABLE READ / SERIALIZABLE, at a lock on a
// row changed since the snapshot, or at commit). Nothing of that transaction
// commits, and the same request again is the right answer. Before the fix only
// the actor fence's own lock (requireActorActiveInTx) answered it retryable; the
// same abort on the fence chain's other locks (lockUserRowsOn,
// lockNamedKeysInTxOn) or at commit came back as a plain error, which the
// transports answer 500, and ReassignOwnedSecrets skipped it per secret and
// reported "0 reassigned" with no error.
//
// Each actorGrantCases write runs on a replica whose storage fails once with
// the SQLSTATE: at "lock" the first row or named-key lock inside a transaction
// (the fence chain's first lock), at "commit" the commit of the transaction that
// ran the actor fence, after its callback succeeded (it is rolled back). The
// error must be the retryable ErrStorageReadUnavailable and nothing of the
// grant may land.

import (
	"context"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

// conflictCore is a core over replica A whose storage returns a
// *pgconn.PgError with code once, at `at`: "lock" is the first row or
// named-key lock inside a transaction, "commit" the commit of the first
// top-level transaction that locked actorID's row (the actor fence). fired
// reports whether it did, so a case that never reached the point fails loudly.
func conflictCore(t *testing.T, f *ctaReview, actorID uint, code, at string) (c *KeyorixCore, fired func() bool) {
	t.Helper()
	var (
		mu     sync.Mutex
		depth  int
		fenced bool
		done   bool
	)
	take := func(kind string) error {
		mu.Lock()
		defer mu.Unlock()
		if done || kind != at || depth == 0 || (kind == "commit" && !fenced) {
			return nil
		}
		done = true
		return &pgconn.PgError{Code: code, Message: "injected transaction conflict"}
	}
	lock := &storeHooks{
		WrapTx: true,
		LockUserForUpdate: func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
			if err := take("lock"); err != nil {
				return nil, err
			}
			if id == actorID {
				mu.Lock()
				fenced = true
				mu.Unlock()
			}
			return next.LockUserForUpdate(ctx, id)
		},
		LockNamedKeyInTx: func(next storage.Storage, ctx context.Context, key string) error {
			if err := take("lock"); err != nil {
				return err
			}
			return next.LockNamedKeyInTx(ctx, key)
		},
		LockNamedKeyInTxShared: func(next storage.Storage, ctx context.Context, key string) error {
			if err := take("lock"); err != nil {
				return err
			}
			return next.LockNamedKeyInTxShared(ctx, key)
		},
	}
	// The outer layer sees only top-level transactions: the callback gets the
	// inner layer's handle, so a savepoint never reaches this hook.
	top := &storeHooks{
		WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
			mu.Lock()
			depth++
			fenced = false
			mu.Unlock()
			defer func() { mu.Lock(); depth--; mu.Unlock() }()
			return next.WithTransaction(ctx, func(tx storage.Storage) error {
				if err := fn(tx); err != nil {
					return err
				}
				return take("commit")
			})
		},
	}
	c = NewKeyorixCore(hooked(hooked(localstore.NewLocalStorage(f.dbA), lock), top))
	c.SetAuthEncryptor(f.enc)
	return c, func() bool { mu.Lock(); defer mu.Unlock(); return done }
}

// TestActorGrant_TxConflictIsRetryable: every grant that re-checks its actor in
// its transaction answers a 40P01 or 40001 on the fence's lock path or at commit
// with the retryable ErrStorageReadUnavailable, and nothing of it lands.
func TestActorGrant_TxConflictIsRetryable(t *testing.T) {
	for _, be := range c12Backends {
		for _, at := range []string{"lock", "commit"} {
			for _, code := range []string{"40P01", "40001"} {
				for _, tc := range actorGrantCases {
					t.Run(be.name+"/"+at+"/"+code+"/"+tc.name, func(t *testing.T) {
						f := be.open(t)
						w := newActorGrantWorld(t, f)
						if tc.prepare != nil {
							tc.prepare(w)
						}
						before := tc.landed(w)
						c, fired := conflictCore(t, f, w.actor.ID, code, at)
						err := tc.grant(w, c)
						require.True(t, fired(), "the injected %s must have been reached at %s", code, at)
						require.Error(t, err, "a grant whose transaction PostgreSQL aborted must not report success")
						require.Truef(t, IsStorageReadUnavailable(err), "SQLSTATE %s must be answered retryable (ErrStorageReadUnavailable), got %v", code, err)
						require.Equal(t, before, tc.landed(w), "nothing of the aborted grant may land")
					})
				}
			}
		}
	}
}
