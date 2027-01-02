package core

// ACCOUNT-STATE-TAILS-2 item 1, the real race behind
// TestActorGrant_TxConflictIsRetryable: two replicas (independent connection
// pools into one PostgreSQL database, configured for REPEATABLE READ or
// SERIALIZABLE through default_transaction_isolation, as a DBA may set it on
// the server or the role) race a grant against a suspension. Replica B's
// SuspendUser has updated the account row and holds it; replica A's grant
// (SetUserRoles by an admin actor) waits on that row in its fence chain; B
// commits. PostgreSQL then aborts A with 40001: the row changed after A's
// snapshot. Before the fix the abort on the grantee's row (lockUserRowsOn) came
// back as a plain error, which the transports answer 500; the actor's row
// (requireActorActiveInTx) was already answered retryable. The loser must get
// the retryable ErrStorageReadUnavailable, and nothing may be granted.
//
// At READ COMMITTED, the product default, the same interleaving does not abort:
// A's lock returns the committed row and its fence decides on it (the ADR-139
// actor refusal, TestActorGrantRace_vs_SuspendActor). SQLite serializes every
// write transaction (BEGIN IMMEDIATE) and never raises either SQLSTATE; the
// SQLite half of this item is the injected abort in
// TestActorGrant_TxConflictIsRetryable.

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

func TestSuspendVsGrant_TxConflictIsRetryable_TwoReplicasPostgres(t *testing.T) {
	for _, iso := range []string{"repeatable read", "serializable"} {
		for _, suspend := range []string{"grantee", "actor"} {
			t.Run(iso+"/suspend-"+suspend, func(t *testing.T) {
				appName := pgdsn.UniqueApplicationName("kx_ast2")
				u, err := url.Parse(pgdsn.WithApplicationName(pgIsolatedSchemaDSN(t, pgTestDSN(t)), appName))
				require.NoError(t, err)
				q := u.Query()
				q.Set("default_transaction_isolation", iso)
				// pgx does not read "+" as a space in a URL value.
				u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
				dsn := u.String()
				f := newCTAReviewOn(t, func() *gorm.DB { return pgOpen(t, dsn) })
				f.appName = appName

				var level string
				require.NoError(t, f.dbA.Raw("SHOW default_transaction_isolation").Scan(&level).Error)
				require.Equal(t, iso, level, "replica A must run at the configured isolation")

				// A second install admin is the actor, so it can be suspended
				// without tripping the last-admin guard.
				actor := f.user("ast2-actor", "project_admin")
				f.grantAt(actor.ID, "admin", Scope{})
				grantee := f.user("ast2-grantee", "project_viewer")
				viewer, err := f.setup.Storage().GetRoleByName(f.ctx, "project_viewer")
				require.NoError(t, err)
				scope := Scope{ProjectID: f.projectID, EnvironmentID: f.envID}
				suspendID := grantee.ID
				if suspend == "actor" {
					suspendID = actor.ID
				}

				// B holds the suspended row (updated, uncommitted) until A waits on it.
				holding := make(chan struct{})
				coreB := NewKeyorixCore(hooked(localstore.NewLocalStorage(f.dbB), &storeHooks{
					WrapTx: true,
					SetAccountState: func(next storage.Storage, ctx context.Context, id uint, state string, at time.Time) error {
						if err := next.SetAccountState(ctx, id, state, at); err != nil {
							return err
						}
						close(holding)
						deadline := time.Now().Add(20 * time.Second)
						for f.lockWaiters() == 0 {
							if time.Now().After(deadline) {
								return errors.New("replica A never waited on the suspended row")
							}
							time.Sleep(20 * time.Millisecond)
						}
						return nil
					},
				}))
				coreB.SetAuthEncryptor(f.enc)
				suspended := make(chan error, 1)
				go func() { suspended <- coreB.SuspendUser(f.ctx, f.adminID, suspendID) }()
				<-holding

				grantErr := f.coreA.SetUserRoles(f.ctx, actor.ID, grantee.ID, []uint{viewer.ID}, scope, false)
				require.NoError(t, <-suspended, "the suspension must commit")

				var state string
				require.NoError(t, f.setupDB.Model(&models.User{}).Where("id = ?", suspendID).Pluck("account_state", &state).Error)
				require.Equal(t, AccountSuspended, state)
				var landed int64
				require.NoError(t, f.setupDB.Model(&models.UserRole{}).
					Where("user_id = ? AND role_id = ? AND environment_id = ?", grantee.ID, viewer.ID, f.envID).Count(&landed).Error)
				require.Zero(t, landed, "nothing may be granted by the grant that lost the race")
				require.Error(t, grantErr, "the grant that lost the race must not report success")
				require.Truef(t, IsStorageReadUnavailable(grantErr),
					"the loser must get the retryable ErrStorageReadUnavailable (SQLSTATE 40001 at %s), got %v", iso, grantErr)
				pgErr, ok := errors.AsType[*pgconn.PgError](grantErr)
				require.True(t, ok && pgErr.Code == "40001", "the abort must be PostgreSQL's serialization failure, got %v", grantErr)
			})
		}
	}
}
