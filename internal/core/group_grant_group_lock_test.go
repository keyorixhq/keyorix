// group_grant_group_lock_test.go — GRANT-GROUP-LOCK-1 (F-GRANT-1, permanent path):
// AssignRoleToGroup read the group BEFORE it took sodGrantLockKey("group", id), and
// DeleteGroup did not take that key at all, so a delete committing between the check
// and the write let the grant and its role.group_assigned row land on a soft-deleted
// group, which a restore would bring back with the role.
//
// Every case runs on two legs:
//   - Postgres (pg-gated, KEYORIX_TEST_PG_DSN): replica B and the harness each have
//     their own *gorm.DB; the harness's named lock is a real advisory lock on its own
//     connection, so it excludes B the way another replica would.
//   - SQLite: a file database opened through two *gorm.DB handles, one for replica B
//     and one for the harness's writes. The named lock on SQLite is the store's
//     in-process queue (an SQLite deployment is one process), so the harness takes
//     B's store's lock: that IS the lock B contends on in production.
package core

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/i18n"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	kxstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

type groupLockWorld struct {
	storeB  *kxstore.LocalStorage // replica B's store
	locker  storage.Storage       // whose WithNamedLock the harness takes
	deleter storage.Storage       // the harness's writes, on its own *gorm.DB
	db      *gorm.DB              // read-back, the harness's handle
	groupID uint
	roleID  uint
}

func (w *groupLockWorld) replicaB(h *storagetest.StoreHooks) *KeyorixCore {
	if h == nil {
		return NewKeyorixCore(w.storeB)
	}
	h.WrapTx = true
	return NewKeyorixCore(storagetest.Hooked(w.storeB, h))
}

func (w *groupLockWorld) seed(t *testing.T) {
	t.Helper()
	role := models.Role{Name: "ggl1-role", AssignableScope: models.RoleAssignableAny}
	require.NoError(t, w.db.Create(&role).Error)
	// SCIM-managed so the SCIM legs (group_join_group_lock_test.go) reach the lock;
	// native grant and join paths ignore the marker.
	group := models.Group{Name: "ggl1-group", NameFolded: "ggl1-group", SCIMManaged: true}
	require.NoError(t, w.db.Create(&group).Error)
	w.groupID, w.roleID = group.ID, role.ID
}

// requireNoGrant asserts no group_roles row and no role.group_assigned row (in
// the chain or still pending) exist for the group.
func (w *groupLockWorld) grantRows(t *testing.T) (grants, audits int64) {
	t.Helper()
	require.NoError(t, w.db.Model(&models.GroupRole{}).Where("group_id = ?", w.groupID).Count(&grants).Error)
	var chained, pending int64
	require.NoError(t, w.db.Model(&models.AuditEvent{}).Where("event_type = ?", EventRoleGroupAssigned).Count(&chained).Error)
	require.NoError(t, w.db.Model(&models.PendingAuditEvent{}).Where("event_type = ?", EventRoleGroupAssigned).Count(&pending).Error)
	return grants, chained + pending
}

func (w *groupLockWorld) groupLive(t *testing.T) bool {
	t.Helper()
	var n int64
	require.NoError(t, w.db.Model(&models.Group{}).Where("id = ?", w.groupID).Count(&n).Error)
	return n == 1
}

func sqliteGroupLockWorld(t *testing.T) *groupLockWorld {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	dsn := "file:" + filepath.Join(t.TempDir(), "ggl1.db") + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	open := func() *gorm.DB {
		db, err := gorm.Open(sqlitedialect.Open(dsn), &gorm.Config{})
		require.NoError(t, err)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		sqlDB.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = sqlDB.Close() })
		return db
	}
	dbA := open()
	require.NoError(t, kxstorage.MigrateExisting(dbA))
	storeB := kxstore.NewLocalStorage(open())
	w := &groupLockWorld{storeB: storeB, locker: storeB, deleter: kxstore.NewLocalStorage(dbA), db: dbA}
	w.seed(t)
	return w
}

func pgGroupLockWorld(t *testing.T) *groupLockWorld {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	dsn := pgMigratedDatabaseDSN(t, pgTestDSN(t))
	dbA, dbB := pgOpen(t, dsn), pgOpen(t, dsn)
	storeA := kxstore.NewLocalStorage(dbA)
	w := &groupLockWorld{storeB: kxstore.NewLocalStorage(dbB), locker: storeA, deleter: storeA, db: dbA}
	w.seed(t)
	return w
}

func forEachGroupLockLeg(t *testing.T, run func(t *testing.T, w *groupLockWorld)) {
	t.Run("sqlite", func(t *testing.T) { run(t, sqliteGroupLockWorld(t)) })
	t.Run("postgres", func(t *testing.T) { run(t, pgGroupLockWorld(t)) })
}

// grantParkedAtGroupLock is opParkedAtGroupLock for B's AssignRoleToGroup.
func grantParkedAtGroupLock(t *testing.T, w *groupLockWorld, during func(ctx context.Context) error) error {
	t.Helper()
	return opParkedAtGroupLock(t, w, func(ctx context.Context, b *KeyorixCore) error {
		return b.AssignRoleToGroup(ctx, 0, w.groupID, w.roleID, Scope{}, false)
	}, during)
}

// opParkedAtGroupLock holds the group's key on the harness side, starts op on
// replica B, waits until B has asked for that key, runs during (still holding
// the key), releases, and returns B's result. An op that never asks for the key
// (the bug the sibling tests catch) finishes first; during still runs, after
// it, so the caller's assertions on the outcome decide.
func opParkedAtGroupLock(t *testing.T, w *groupLockWorld, op func(ctx context.Context, b *KeyorixCore) error, during func(ctx context.Context) error) error {
	t.Helper()
	key := sodGrantLockKey("group", w.groupID)
	reached := make(chan struct{})
	var once sync.Once
	b := w.replicaB(&storagetest.StoreHooks{
		WithNamedLock: func(next storage.Storage, ctx context.Context, k string, fn func(ctx context.Context) error) error {
			if k == key {
				once.Do(func() { close(reached) })
			}
			return next.WithNamedLock(ctx, k, fn)
		},
	})
	errB := make(chan error, 1)
	var early *error
	require.NoError(t, w.locker.WithNamedLock(context.Background(), key, func(ctx context.Context) error {
		go func() {
			bctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			errB <- op(bctx, b)
		}()
		select {
		case <-reached:
		case err := <-errB:
			t.Logf("replica B finished without asking for the group lock (err=%v)", err)
			early = &err
		case <-time.After(30 * time.Second):
			return errors.New("replica B neither asked for the group lock nor finished")
		}
		return during(ctx)
	}))
	if early != nil {
		return *early
	}
	select {
	case err := <-errB:
		return err
	case <-time.After(60 * time.Second):
		t.Fatal("replica B did not finish after the group lock was released")
		return nil
	}
}

// TestAssignRoleToGroup_GroupDeletedWhileGrantWaitsForLock_IsRefused is the
// brief's red test: B parks at the group lock, the harness soft-deletes the group
// under that lock and releases. On main B had already passed its pre-lock check
// and wrote the grant and its audit row for the deleted group.
func TestAssignRoleToGroup_GroupDeletedWhileGrantWaitsForLock_IsRefused(t *testing.T) {
	forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
		err := grantParkedAtGroupLock(t, w, func(ctx context.Context) error {
			return w.deleter.DeleteGroup(ctx, w.groupID)
		})
		require.Error(t, err, "a grant to a group deleted while it waited for the group lock was accepted")
		require.ErrorIs(t, err, storage.ErrGroupNotFound)
		require.Contains(t, err.Error(), "group not found", "same refusal text as the pre-lock check")
		grants, audits := w.grantRows(t)
		require.Zero(t, grants, "a refused grant must leave no group_roles row")
		require.Zero(t, audits, "a refused grant must leave no role.group_assigned row")
	})
}

// TestAssignRoleToGroup_ParkedGrantToLiveGroup_Commits is the control for the
// test above: the same harness without the delete. It proves the parking does not
// itself refuse B and that the audit tables counted above are where the grant's
// row lands.
func TestAssignRoleToGroup_ParkedGrantToLiveGroup_Commits(t *testing.T) {
	forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
		err := grantParkedAtGroupLock(t, w, func(context.Context) error { return nil })
		require.NoError(t, err)
		grants, audits := w.grantRows(t)
		require.EqualValues(t, 1, grants)
		require.EqualValues(t, 1, audits)
	})
}

// TestDeleteGroup_WaitsForTheGroupGrantKey: DeleteGroup takes
// sodGrantLockKey("group", id), so it cannot commit inside a grant's section. On
// main it took only the last-admin guard keys and deleted at once.
func TestDeleteGroup_WaitsForTheGroupGrantKey(t *testing.T) {
	forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
		a := w.replicaB(nil)
		done := make(chan error, 1)
		require.NoError(t, w.locker.WithNamedLock(context.Background(), sodGrantLockKey("group", w.groupID), func(ctx context.Context) error {
			go func() {
				actx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				done <- a.DeleteGroup(actx, 0, w.groupID)
			}()
			select {
			case err := <-done:
				return fmt.Errorf("DeleteGroup finished (err=%v) while the group's grant key was held", err)
			case <-time.After(750 * time.Millisecond):
			}
			if !w.groupLive(t) {
				return errors.New("the group was deleted while its grant key was held")
			}
			return nil
		}))
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(60 * time.Second):
			t.Fatal("DeleteGroup did not finish after the key was released")
		}
		require.False(t, w.groupLive(t))
	})
}

// TestGroupGrant_GroupDeletedInsideGrantTransaction_IsRefused covers the check in
// the write transaction (grantGroupRoleAudited), for both callers: the group is
// soft-deleted right after the grant's transaction took the group key in tx, by a
// writer that holds no named lock (a replica whose lock was lost, an older
// replica). Postgres: the delete commits on the harness's own connection; SQLite:
// the transaction is the single writer, so the delete runs through it (and rolls
// back with it). A check made only before the transaction misses it.
func TestGroupGrant_GroupDeletedInsideGrantTransaction_IsRefused(t *testing.T) {
	grants := map[string]func(ctx context.Context, c *KeyorixCore, w *groupLockWorld) error{
		"permanent": func(ctx context.Context, c *KeyorixCore, w *groupLockWorld) error {
			return c.AssignRoleToGroup(ctx, 0, w.groupID, w.roleID, Scope{}, false)
		},
		"time-bound": func(ctx context.Context, c *KeyorixCore, w *groupLockWorld) error {
			return c.AssignGroupRoleWithExpiry(ctx, 0, w.groupID, w.roleID, Scope{}, time.Now().Add(time.Hour), false)
		},
	}
	for name, grant := range grants {
		t.Run(name, func(t *testing.T) {
			forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
				pg := w.locker != storage.Storage(w.storeB)
				key := sodGrantLockKey("group", w.groupID)
				var fired bool
				b := w.replicaB(&storagetest.StoreHooks{
					LockNamedKeyInTx: func(next storage.Storage, ctx context.Context, k string) error {
						if err := next.LockNamedKeyInTx(ctx, k); err != nil || k != key || fired {
							return err
						}
						fired = true
						if pg {
							return w.deleter.DeleteGroup(context.Background(), w.groupID)
						}
						return next.DeleteGroup(ctx, w.groupID)
					},
				})
				err := grant(context.Background(), b, w)
				require.True(t, fired, "fixture: the grant's transaction must take the group key in tx")
				require.Error(t, err, "a grant whose group was deleted inside its transaction was accepted")
				require.ErrorIs(t, err, storage.ErrGroupNotFound)
				grants, audits := w.grantRows(t)
				require.Zero(t, grants, "a refused grant must leave no group_roles row")
				require.Zero(t, audits, "a refused grant must leave no role.group_assigned row")
			})
		})
	}
}
