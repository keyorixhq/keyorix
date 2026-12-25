package core

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/require"
)

// scimLastAdminRounds is how many times each race below is run. One round can pass by
// luck of scheduling; several rounds make a missing cross-replica lock show up as a
// round in which both deactivations succeed.
const scimLastAdminRounds = 5

// TestSCIMLastAdmin_CrossReplica_Postgres is the evidence for HA-6: two replicas,
// each with its own *gorm.DB connection, LocalStorage and KeyorixCore (so each has
// its own in-process accountStateMu), deactivate the install's last two admins
// through SCIM at the same instant. In every round exactly one deactivation
// succeeds, the other is refused with ErrLastAdminDeactivation, and exactly one
// admin stays active, read back from a third connection.
//
// The deactivating paths are UpdateSCIMUser (active=false) and DeprovisionSCIMUser;
// both take storage.WithNamedLock(ctx, lastAdminGuardLockKey, ...) around the
// last-admin check and the write (internal/core/scim.go). The second subtest races
// one of each, so the two SCIM paths are shown to be serialized against each other,
// not only each path against itself.
//
// Each round runs on a fresh database holding the full production schema: a
// deprovisioned user cannot be brought back through SCIM, and a hand-picked
// AutoMigrate list misses tables the deactivation writes (PATs, sessions), which
// makes both racers fail with a storage error, leaves both admins active and would
// satisfy an "at least one admin survives" check by accident.
func TestSCIMLastAdmin_CrossReplica_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)

	type deactivate func(ctx context.Context, c *KeyorixCore, id uint) error
	updateInactive := func(ctx context.Context, c *KeyorixCore, id uint) error {
		inactive := false
		_, err := c.UpdateSCIMUser(ctx, 0, id, nil, nil, &inactive)
		return err
	}
	deprovision := func(ctx context.Context, c *KeyorixCore, id uint) error {
		return c.DeprovisionSCIMUser(ctx, 0, id)
	}

	cases := []struct {
		name     string
		opA, opB deactivate
	}{
		{"UpdateSCIMUser_vs_UpdateSCIMUser", updateInactive, updateInactive},
		{"UpdateSCIMUser_vs_DeprovisionSCIMUser", updateInactive, deprovision},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for round := 1; round <= scimLastAdminRounds; round++ {
				t.Run(fmt.Sprintf("round_%d", round), func(t *testing.T) {
					raceSCIMLastAdminDeactivation(t, base, tc.opA, tc.opB)
				})
			}
		})
	}
}

// raceSCIMLastAdminDeactivation builds an install whose only admins are two
// SCIM-managed users, runs opA (replica A, admin 1) and opB (replica B, admin 2) at
// the same instant, and checks that exactly one of them won.
func raceSCIMLastAdminDeactivation(t *testing.T, base string, opA, opB func(context.Context, *KeyorixCore, uint) error) {
	t.Helper()
	ctx := context.Background()
	dsn := pgMigratedDatabaseDSN(t, base)

	setupCore := NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn)))
	setupCore.SetBootstrapToken("scim-lastadmin-xr-token")
	bootRes, err := setupCore.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "scimxrboot", Email: "scimxrboot@example.com", Password: "Xk7#Qp2$Rn5@Wv9!",
		DisplayName: "Install Owner", Token: "scim-lastadmin-xr-token",
	})
	require.NoError(t, err)
	adminRole, err := setupCore.Storage().GetRoleByName(ctx, "admin")
	require.NoError(t, err)

	admin1, err := setupCore.ProvisionSCIMUser(ctx, 0, "scim-xr-admin-1@example.com", "SCIM XR Admin 1", "", "ext-scim-xr-admin-1", true)
	require.NoError(t, err)
	require.NoError(t, setupCore.AssignUserRole(ctx, bootRes.User.ID, admin1.ID, adminRole.ID, Scope{}, false))
	admin2, err := setupCore.ProvisionSCIMUser(ctx, 0, "scim-xr-admin-2@example.com", "SCIM XR Admin 2", "", "ext-scim-xr-admin-2", true)
	require.NoError(t, err)
	require.NoError(t, setupCore.AssignUserRole(ctx, bootRes.User.ID, admin2.ID, adminRole.ID, Scope{}, false))
	// Leave exactly two global admins, both SCIM-managed.
	require.NoError(t, setupCore.RemoveUserRole(ctx, bootRes.User.ID, bootRes.User.ID, adminRole.ID, Scope{}))

	coreA := NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn)))
	coreB := NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn)))
	verifier := pgOpen(t, dsn)
	isActive := func(id uint) bool {
		t.Helper()
		var active bool
		require.NoError(t, verifier.WithContext(ctx).Model(&models.User{}).Where("id = ?", id).Pluck("is_active", &active).Error)
		return active
	}
	require.True(t, isActive(admin1.ID) && isActive(admin2.ID), "both admins must start active")

	res := raceReplicas(t,
		func() error { return opA(ctx, coreA, admin1.ID) },
		func() error { return opB(ctx, coreB, admin2.ID) },
	)
	a1, a2 := isActive(admin1.ID), isActive(admin2.ID)
	t.Logf("errA=%v errB=%v admin1 active=%v admin2 active=%v", res.ErrA, res.ErrB, a1, a2)

	if !a1 && !a2 {
		t.Fatalf("LAST-ADMIN BYPASS: both of the install's last two admins were deactivated by two racing SCIM "+
			"replicas (errA=%v errB=%v); the install has zero administrators", res.ErrA, res.ErrB)
	}
	require.True(t, (res.ErrA == nil) != (res.ErrB == nil),
		"exactly one deactivation must succeed (errA=%v errB=%v)", res.ErrA, res.ErrB)
	refused, survivor, deactivated := res.ErrB, admin2.ID, admin1.ID
	if res.ErrA != nil {
		refused, survivor, deactivated = res.ErrA, admin1.ID, admin2.ID
	}
	require.True(t, errors.Is(refused, ErrLastAdminDeactivation),
		"the losing deactivation must be refused as the last admin, got %v", refused)
	require.True(t, isActive(survivor), "the refused admin must stay active")
	require.False(t, isActive(deactivated), "the accepted deactivation must have committed")
}
