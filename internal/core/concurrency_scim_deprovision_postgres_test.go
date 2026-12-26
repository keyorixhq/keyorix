// concurrency_scim_deprovision_postgres_test.go — DeprovisionSCIMUser against a
// concurrent role change on a second replica (SECTESTS-CORE-1). The neighbours
// race UpdateSCIMUser (concurrency_scim_lastadmin_postgres_test.go) and the
// SCIM account-state write against SuspendUser
// (concurrency_scim_account_state_race_postgres_test.go); the deprovision path
// itself had no cross-replica test.
//
// Two independent replicas (own LocalStorage, own KeyorixCore, own connection
// pool) share one real Postgres schema; skipped, like those neighbours, when
// KEYORIX_TEST_PG_DSN is unset.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

const scimDeprovisionRaceRounds = 6

// scimDeprovisionFixture is a Postgres schema with a bootstrapped install and
// two independent replicas on it.
type scimDeprovisionFixture struct {
	dsn       string
	setup     *KeyorixCore
	coreA     *KeyorixCore
	coreB     *KeyorixCore
	verifier  *gorm.DB
	bootID    uint
	adminRole uint
}

func newSCIMDeprovisionFixture(t *testing.T) *scimDeprovisionFixture {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	setupDB := pgOpen(t, dsn)
	require.NoError(t, setupDB.AutoMigrate(kxstorage.AllModels()...))
	setup := NewKeyorixCore(localstore.NewLocalStorage(setupDB))
	setup.SetBootstrapToken("scim-deprov-race-token")
	ctx := context.Background()
	boot, err := setup.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "scimdpboot", Email: "scimdpboot@example.com", Password: "Xk7#Qp2$Rn5@Wv9!",
		DisplayName: "Install Owner", Token: "scim-deprov-race-token",
	})
	require.NoError(t, err)
	adminRole, err := setup.Storage().GetRoleByName(ctx, "admin")
	require.NoError(t, err)
	return &scimDeprovisionFixture{
		dsn:       dsn,
		setup:     setup,
		coreA:     NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn))),
		coreB:     NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn))),
		verifier:  pgOpen(t, dsn),
		bootID:    boot.User.ID,
		adminRole: adminRole.ID,
	}
}

// scimUser provisions a SCIM-managed, active user.
func (f *scimDeprovisionFixture) scimUser(t *testing.T, name string) *models.User {
	t.Helper()
	u, err := f.setup.ProvisionSCIMUser(context.Background(), 0, name+"@example.com", name, "", "ext-"+name, true)
	require.NoError(t, err)
	return u
}

func (f *scimDeprovisionFixture) holdsGlobalRole(t *testing.T, userID, roleID uint) bool {
	t.Helper()
	var n int64
	require.NoError(t, f.verifier.Model(&models.UserRole{}).
		Where("user_id = ? AND role_id = ?", userID, roleID).Count(&n).Error)
	return n > 0
}

// TestConcurrency_DeprovisionSCIMUser_CrossReplicaPostgres_NoResurrectedAccess:
// replica A deprovisions a SCIM user while replica B grants that user the admin
// role. Whatever the interleaving, a deprovision that reported success must
// leave the account soft-deleted, inactive and in state deprovisioned: the
// grant either lands first (on a row that is then deprovisioned) or is refused
// because the target is gone, and never reactivates or undeletes the row.
// Afterwards a grant attempted on replica B against the deprovisioned user is
// refused, so the admin role cannot be handed to an account the IdP removed.
func TestConcurrency_DeprovisionSCIMUser_CrossReplicaPostgres_NoResurrectedAccess(t *testing.T) {
	t.Parallel()
	f := newSCIMDeprovisionFixture(t)
	ctx := context.Background()
	scope := Scope{}

	for round := range scimDeprovisionRaceRounds {
		target := f.scimUser(t, "deprov-target-"+string(rune('a'+round)))

		res := raceReplicas(t,
			func() error { return f.coreA.DeprovisionSCIMUser(ctx, 0, target.ID) },
			func() error { return f.coreB.AssignUserRole(ctx, f.bootID, target.ID, f.adminRole, scope, false) },
		)
		t.Logf("round %d: deprovision (A) err=%v, grant admin (B) err=%v", round, res.ErrA, res.ErrB)
		require.NoError(t, res.ErrA, "round %d: the deprovision must succeed: the target is not an admin before B's grant", round)

		var got models.User
		require.NoError(t, f.verifier.WithContext(ctx).Unscoped().First(&got, target.ID).Error)
		assert.True(t, got.DeletedAt.Valid, "round %d: deprovisioned user must stay soft-deleted", round)
		assert.False(t, got.IsActive, "round %d: deprovisioned user must stay inactive", round)
		assert.Equal(t, AccountDeprovisioned, NormalizeAccountState(got.AccountState), "round %d: account state must stay deprovisioned", round)
		_, getErr := f.coreB.storage.GetUser(ctx, target.ID)
		assert.Error(t, getErr, "round %d: replica B must no longer resolve the deprovisioned user as live", round)
		if res.ErrB != nil {
			assert.False(t, f.holdsGlobalRole(t, target.ID, f.adminRole),
				"round %d: a refused grant (%v) must leave no admin assignment behind", round, res.ErrB)
		}

		// After the commit, B's grant on the deprovisioned user must be refused.
		late := f.coreB.AssignUserRole(ctx, f.bootID, target.ID, f.adminRole, scope, false)
		assert.Error(t, late, "round %d: granting a role to an already deprovisioned user must be refused", round)
	}
}

// TestConcurrency_DeprovisionSCIMUser_CrossReplicaPostgres_LastAdminVsRoleRemoval:
// the install's only two admins X and Y; replica A deprovisions X while replica
// B removes Y's admin role. Each op alone leaves one admin, both together leave
// none. The deprovision must hold the same cross-replica last-admin lock as the
// role removal, so at least one of them is refused.
func TestConcurrency_DeprovisionSCIMUser_CrossReplicaPostgres_LastAdminVsRoleRemoval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for round := range scimDeprovisionRaceRounds {
		t.Run("round"+string(rune('0'+round)), func(t *testing.T) {
			f := newSCIMDeprovisionFixture(t)
			x := f.scimUser(t, "lastadmin-x")
			y := f.scimUser(t, "lastadmin-y")
			require.NoError(t, f.setup.AssignUserRole(ctx, f.bootID, x.ID, f.adminRole, Scope{}, false))
			require.NoError(t, f.setup.AssignUserRole(ctx, f.bootID, y.ID, f.adminRole, Scope{}, false))
			// Demote the bootstrap admin: exactly X and Y remain.
			require.NoError(t, f.setup.RemoveUserRole(ctx, f.bootID, f.bootID, f.adminRole, Scope{}))

			res := raceReplicas(t,
				func() error { return f.coreA.DeprovisionSCIMUser(ctx, 0, x.ID) },
				func() error { return f.coreB.RemoveUserRole(ctx, 0, y.ID, f.adminRole, Scope{}) },
			)
			t.Logf("deprovision X (A) err=%v, remove Y's admin role (B) err=%v", res.ErrA, res.ErrB)

			var xRow models.User
			require.NoError(t, f.verifier.WithContext(ctx).Unscoped().First(&xRow, x.ID).Error)
			xAdmin := !xRow.DeletedAt.Valid && xRow.IsActive && f.holdsGlobalRole(t, x.ID, f.adminRole)
			yAdmin := f.holdsGlobalRole(t, y.ID, f.adminRole)
			if !xAdmin && !yAdmin {
				t.Errorf("LAST-ADMIN BYPASS: deprovisioning X on one replica and removing Y's admin role on another "+
					"both committed (errA=%v errB=%v); the install has no administrator", res.ErrA, res.ErrB)
			}
			assert.True(t, xAdmin || yAdmin, "at least one of the install's last two admins must remain after the race")
		})
	}
}
