package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

// scimLastAdminPeerWait is how long replica A, parked at its first users UPDATE,
// waits for replica B to reach its own. With the last-admin serialization in
// place B never gets there while A holds the named lock and the grant row
// locks, so this only bounds the fixed path's run time.
const scimLastAdminPeerWait = 3 * time.Second

// TestConcurrency_DeprovisionSCIMUser_CrossReplicaPostgres_LastAdminGuard is
// the cross-replica counterpart of
// TestConcurrency_DeprovisionSCIMUser_ExactlyOneOfTwoAdminsRemoved (one
// process, one store): two replicas deprovision the install's only two global
// admins over SCIM DELETE at the same time. See raceSCIMLastAdminCrossReplica.
func TestConcurrency_DeprovisionSCIMUser_CrossReplicaPostgres_LastAdminGuard(t *testing.T) {
	t.Parallel()
	raceSCIMLastAdminCrossReplica(t, "DeprovisionSCIMUser", func(ctx context.Context, c *KeyorixCore, id uint) error {
		return c.DeprovisionSCIMUser(ctx, 0, id)
	})
}

// raceSCIMLastAdminCrossReplica runs op on two replicas against the install's
// only two global admins (two different SCIM-managed users), one admin each,
// and asserts exactly one admin survives. Each replica has its own *gorm.DB
// connection pool, LocalStorage and KeyorixCore on the SAME PostgreSQL schema,
// so accountStateMu (per process) cannot serialize them; only
// lastAdminGuardLockKey's advisory lock and the in-transaction
// fenceLastAdminDeactivationOn (grant rows FOR UPDATE) can.
//
// The interleaving is forced, not left to the scheduler: a one-shot GORM
// callback on each replica's own connection parks it before its first UPDATE
// of the users table, i.e. after its last-admin check and before its
// deactivating write. If both replicas reach that point, both passed the check
// while the other admin was still active (the bypass window), and both are
// released together. If B does not reach it within scimLastAdminPeerWait (it
// waits on the lock or the grant rows A holds), A is released alone and B then
// checks against A's committed deactivation.
//
// SQLite: skipped (needs KEYORIX_TEST_PG_DSN). There the named lock is an
// in-process mutex and every replica is one process, which the in-process
// TestConcurrency_*SCIMUser_ExactlyOneOfTwoAdminsRemoved tests cover; there is
// no cross-connection case to create.
func raceSCIMLastAdminCrossReplica(t *testing.T, fn string, op func(ctx context.Context, c *KeyorixCore, id uint) error) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))

	setupDB := pgOpen(t, dsn)
	// Every table the deactivating transaction touches (sessions, PATs, step-up
	// grants, ...): a missing one fails both writes and makes "an admin survived"
	// hold without any race having happened.
	require.NoError(t, setupDB.AutoMigrate(kxstorage.AllModels()...))
	setupCore := NewKeyorixCore(localstore.NewLocalStorage(setupDB))
	setupCore.SetBootstrapToken("scim-lastadmin-race-token")
	ctx := context.Background()

	bootRes, err := setupCore.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "scimlaboot", Email: "scimlaboot@example.com", Password: "Xk7#Qp2$Rn5@Wv9!",
		DisplayName: "Install Owner", Token: "scim-lastadmin-race-token",
	})
	require.NoError(t, err)
	adminRole, err := setupCore.Storage().GetRoleByName(ctx, "admin")
	require.NoError(t, err)

	admin1, err := setupCore.ProvisionSCIMUser(ctx, 0, "scim-admin-1@example.com", "SCIM Admin 1", "", "ext-scim-admin-1", true)
	require.NoError(t, err)
	require.NoError(t, setupCore.AssignUserRole(ctx, bootRes.User.ID, admin1.ID, adminRole.ID, Scope{}, false))
	admin2, err := setupCore.ProvisionSCIMUser(ctx, 0, "scim-admin-2@example.com", "SCIM Admin 2", "", "ext-scim-admin-2", true)
	require.NoError(t, err)
	require.NoError(t, setupCore.AssignUserRole(ctx, bootRes.User.ID, admin2.ID, adminRole.ID, Scope{}, false))
	// Leave exactly two global admins, both SCIM-managed.
	require.NoError(t, setupCore.RemoveUserRole(ctx, bootRes.User.ID, bootRes.User.ID, adminRole.ID, Scope{}))

	dbA, dbB := pgOpen(t, dsn), pgOpen(t, dsn)
	coreA := NewKeyorixCore(localstore.NewLocalStorage(dbA))
	coreB := NewKeyorixCore(localstore.NewLocalStorage(dbB))
	spA := newSyncPoint(t, dbA, fn, "update", "users")
	spB := newSyncPoint(t, dbB, fn, "update", "users")
	// Release both on every exit path: a parked op holds connections the pool
	// closes in later cleanups wait for.
	t.Cleanup(func() { spA.resume(); spB.resume() })
	spA.arm()
	spB.arm()

	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- op(ctx, coreA, admin1.ID) }()
	go func() { errB <- op(ctx, coreB, admin2.ID) }()

	// first is whichever replica reaches its users UPDATE first (it won the
	// named lock, or there is none); then wait for the other.
	var first, second *syncPoint
	var firstErr, secondErr chan error
	select {
	case <-spA.arrived:
		first, second, firstErr, secondErr = spA, spB, errA, errB
	case <-spB.arrived:
		first, second, firstErr, secondErr = spB, spA, errB, errA
	case <-time.After(syncPointArrivalTimeout):
		t.Fatalf("neither replica reached its users UPDATE (%s)", spA.name)
	}
	bothPastCheck := second.waitArrive(scimLastAdminPeerWait)
	first.resume()
	if bothPastCheck {
		second.resume()
	}
	firstGot := <-firstErr
	var secondGot error
	if bothPastCheck {
		secondGot = <-secondErr
	} else {
		// The second replica was held off by the first. It either refuses before
		// any users UPDATE or parks there (its own deactivation): let it through.
		select {
		case secondGot = <-secondErr:
		case <-second.arrived:
			second.resume()
			secondGot = <-secondErr
		case <-time.After(syncPointArrivalTimeout):
			t.Fatalf("the second replica neither finished nor reached its users UPDATE (%s)", second.name)
		}
	}
	gotA, gotB := firstGot, secondGot
	if first == spB {
		gotA, gotB = secondGot, firstGot
	}
	t.Logf("both replicas past the last-admin check before either wrote: %v", bothPastCheck)
	t.Logf("%s admin1 (replica A): %v", fn, gotA)
	t.Logf("%s admin2 (replica B): %v", fn, gotB)
	failOnMissingRelation(t, fn, gotA, gotB)

	// Verify from a fresh connection, independent of either replica.
	verifierDB := pgOpen(t, dsn)
	var survivors int64
	require.NoError(t, verifierDB.WithContext(ctx).Model(&models.User{}).
		Where("id IN ? AND is_active = ?", []uint{admin1.ID, admin2.ID}, true).Count(&survivors).Error)

	assert.Falsef(t, bothPastCheck, "LAST-ADMIN BYPASS WINDOW: both replicas passed the last-admin check before either "+
		"deactivated its target (errA=%v errB=%v)", gotA, gotB)
	assert.Equalf(t, int64(1), survivors, "exactly one of the install's last two admins must survive two concurrent "+
		"cross-replica %s calls (errA=%v errB=%v)", fn, gotA, gotB)
	// Exactly one call succeeds and the other is the guard's refusal: two
	// failures (e.g. a storage error on both) would leave both admins and prove
	// nothing about the guard.
	if gotA == nil {
		assert.ErrorIs(t, gotB, ErrLastAdminDeactivation)
	} else {
		assert.ErrorIs(t, gotA, ErrLastAdminDeactivation)
		assert.NoError(t, gotB)
	}
}
