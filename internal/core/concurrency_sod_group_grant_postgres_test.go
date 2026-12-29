package core

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConcurrency_GroupRoleGrant_CrossReplicaPostgres_SoDBypass is issue #1780's
// regression: AssignRoleToGroup/AssignGroupRoleWithExpiry serialize their
// check-then-write on sodGrantLockKey("group", groupID), but
// requireGroupGrantNoSoDViolation evaluates each MEMBER's held-permission set --
// a different resource than the group key covers. AssignUserRole/
// AssignUserRoleWithExpiry serialize on sodGrantLockKey("user", userID)
// directly. Two different keys for what is, from the SoD invariant's point of
// view, the same resource (member U's effective permission set) -- so a
// group-role grant to a group containing U and a direct role grant to U can
// each read U's pre-grant state clean and both commit, leaving U holding both
// halves of a toxic pair.
//
// Same shape as TestConcurrency_AssignUserRole_CrossReplicaPostgres_SoDBypass
// (concurrency_sod_grant_postgres_test.go), reached through the group edge
// instead of two direct grants.
func TestConcurrency_GroupRoleGrant_CrossReplicaPostgres_SoDBypass(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)
	dsn := pgIsolatedSchemaDSN(t, base)

	setupDB := pgOpen(t, dsn)
	require.NoError(t, setupDB.AutoMigrate(sodGrantModels...))
	setupStorage := localstore.NewLocalStorage(setupDB)
	setupCore := NewKeyorixCore(setupStorage)
	setupCore.SetBootstrapToken("sod-group-race-token")
	ctx := context.Background()

	bootRes, err := setupCore.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!",
		DisplayName: "Admin", Token: "sod-group-race-token",
	})
	require.NoError(t, err)

	perms, err := setupCore.ListPermissions(ctx)
	require.NoError(t, err)
	var rolesAssignID, secretsDeleteID uint
	for _, p := range perms {
		switch p.Name {
		case "roles.assign":
			rolesAssignID = p.ID
		case "secrets.delete":
			secretsDeleteID = p.ID
		}
	}
	require.NotZero(t, rolesAssignID, "roles.assign must be seeded")
	require.NotZero(t, secretsDeleteID, "secrets.delete must be seeded")

	roleAName, err := identity.NewFoldedName("sod-group-race-role-a")
	require.NoError(t, err)
	roleA, err := setupCore.Storage().CreateRole(ctx, roleAName, "grants roles.assign")
	require.NoError(t, err)
	require.NoError(t, setupCore.Storage().SetRoleAssignableScope(ctx, roleA.ID, models.RoleAssignableAny)) // granted at Scope{} below (#3546)
	require.NoError(t, setupCore.AssignPermissionToRole(ctx, 0, roleA.ID, rolesAssignID, false))
	roleBName, err := identity.NewFoldedName("sod-group-race-role-b")
	require.NoError(t, err)
	roleB, err := setupCore.Storage().CreateRole(ctx, roleBName, "grants secrets.delete")
	require.NoError(t, err)
	require.NoError(t, setupCore.Storage().SetRoleAssignableScope(ctx, roleB.ID, models.RoleAssignableAny))
	require.NoError(t, setupCore.AssignPermissionToRole(ctx, 0, roleB.ID, secretsDeleteID, false))

	_, err = setupCore.CreateSoDPolicy(ctx, bootRes.User.ID, "group-race-policy", "roles.assign + secrets.delete is toxic", "roles.assign", "secrets.delete")
	require.NoError(t, err)

	// Target U is a member of group G. Group G will receive roleA; U will
	// separately receive roleB directly.
	target, err := setupCore.CreateUser(ctx, &CreateUserRequest{
		Username: "sod-group-target", Email: "sod-group-target@example.com", Password: "Qr7#Kp2$Lm5@Vn9!",
	})
	require.NoError(t, err)
	group, err := setupCore.CreateGroup(ctx, 0, &CreateGroupRequest{Name: "sod-race-group"})
	require.NoError(t, err)
	require.NoError(t, setupCore.AddUserToGroup(ctx, bootRes.User.ID, false, target.ID, group.ID, 0))

	// Two independent replicas, own connections into the SAME schema.
	dbA := pgOpen(t, dsn)
	coreA := NewKeyorixCore(localstore.NewLocalStorage(dbA))
	dbB := pgOpen(t, dsn)
	coreB := NewKeyorixCore(localstore.NewLocalStorage(dbB))

	var wg sync.WaitGroup
	start := make(chan struct{})
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		// Replica A: grant roleA (roles.assign) to the GROUP.
		errA = coreA.AssignRoleToGroup(ctx, bootRes.User.ID, group.ID, roleA.ID, Scope{}, false)
	}()
	go func() {
		defer wg.Done()
		<-start
		// Replica B: grant roleB (secrets.delete) directly to the MEMBER.
		errB = coreB.AssignUserRole(ctx, bootRes.User.ID, target.ID, roleB.ID, Scope{}, false)
	}()
	close(start)
	wg.Wait()

	t.Logf("grant A (group roleA/roles.assign) result: %v", errA)
	t.Logf("grant B (direct roleB/secrets.delete) result: %v", errB)

	// Verify from a fresh connection, independent of either racing replica.
	// The target's EFFECTIVE permission set includes roleA only via group
	// membership, so check both the direct grant (roleB) and the group's own
	// role (roleA) -- GetUserRoleIDsAt only returns direct grants, so read the
	// group's role set separately to determine whether roleA actually landed.
	verifierDB := pgOpen(t, dsn)
	verifier := localstore.NewLocalStorage(verifierDB)

	directGrants, err := verifier.GetUserRoleIDsAt(ctx, target.ID, storage.Scope{})
	require.NoError(t, err)
	hasB := false
	for _, rid := range directGrants {
		if rid == roleB.ID {
			hasB = true
		}
	}

	groupRoles, err := verifier.GetGroupRoles(ctx, group.ID)
	require.NoError(t, err)
	hasA := false
	for _, r := range groupRoles {
		if r.ID == roleA.ID {
			hasA = true
		}
	}

	t.Logf("target effectively holds roleA(via group)=%v roleB(direct)=%v", hasA, hasB)

	if hasA && hasB {
		t.Errorf("SoD BYPASS CONFIRMED (issue #1780): target effectively holds BOTH roleA "+
			"(roles.assign, via group membership) and roleB (secrets.delete, direct) -- the "+
			"toxic combination the preventive gate exists to block, granted by two racing "+
			"replicas that each passed an individually-clean check (errA=%v errB=%v)", errA, errB)
	}
	assert.False(t, hasA && hasB, "at most one of the two toxic-pair roles may be live on the target, whether held directly or via group membership")
	assert.True(t, hasA || hasB, "at least one of the two racing grants should have succeeded")
}

// TestConcurrency_TwoGroupGrants_SharedMember_NoDeadlock is the deadlock-safety
// check for #1780's fix: withGroupMemberSoDLocks (rbac_management.go) acquires
// every member's sodGrantLockKey("user", ...) lock, sorted ascending, so that
// two concurrent group-role grants locking an OVERLAPPING member set always
// acquire in the same relative order and can only ever contend, never cycle.
// Two groups sharing members, each granted a non-toxic role concurrently,
// must both complete.
//
// RACE-INTERLEAVE-1: what this proves is deadlock freedom by lock ORDER, and
// it used to prove nothing. With no SoD policy in the fixture the grants never
// took a member lock at all (groupGrantSoDContext: nothing to check). The
// groups also shared ONE member, and a single shared
// lock can never form a cycle, so removing the sort left it green; and
// ListGroupMembers has no ORDER BY, so "listed in an order that would visit
// M1 second" was never in the test's control. Now the groups share TWO
// members and storage is hooked to hand replica A its members ascending and
// replica B descending, so without the sort the two replicas take the shared
// keys in opposite orders. Each replica's sod-grant:user acquisitions are
// recorded and must be ascending; the in-process C-GUARD-3 order check
// (named_lock_order_enable_test.go) also panics on the descending one. Both
// grants must then be live (the effect). The 15s select still catches a real
// hang.
func TestConcurrency_TwoGroupGrants_SharedMember_NoDeadlock(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)
	dsn := pgIsolatedSchemaDSN(t, base)

	setupDB := pgOpen(t, dsn)
	require.NoError(t, setupDB.AutoMigrate(sodGrantModels...))
	setupStorage := localstore.NewLocalStorage(setupDB)
	setupCore := NewKeyorixCore(setupStorage)
	setupCore.SetBootstrapToken("sod-deadlock-token")
	ctx := context.Background()

	bootRes, err := setupCore.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!",
		DisplayName: "Admin", Token: "sod-deadlock-token",
	})
	require.NoError(t, err)

	perms, err := setupCore.ListPermissions(ctx)
	require.NoError(t, err)
	var secretsReadID uint
	for _, p := range perms {
		if p.Name == "secrets.read" {
			secretsReadID = p.ID
		}
	}
	require.NotZero(t, secretsReadID, "secrets.read must be seeded")

	// One SoD policy the granted role cannot violate (secrets.read is in neither
	// half). It must exist: with no policy at all groupGrantSoDContext reports
	// nothing to check and the grant never takes the member locks, which is how
	// this test used to pass without ever acquiring one.
	_, err = setupCore.CreateSoDPolicy(ctx, bootRes.User.ID, "deadlock-policy", "roles.assign + secrets.delete is toxic", "roles.assign", "secrets.delete")
	require.NoError(t, err)
	roleName, err := identity.NewFoldedName("sod-deadlock-role")
	require.NoError(t, err)
	role, err := setupCore.Storage().CreateRole(ctx, roleName, "grants secrets.read")
	require.NoError(t, err)
	require.NoError(t, setupCore.Storage().SetRoleAssignableScope(ctx, role.ID, models.RoleAssignableAny)) // granted at Scope{} below (#3546)
	require.NoError(t, setupCore.AssignPermissionToRole(ctx, 0, role.ID, secretsReadID, false))

	// Three users. Group1 = {M1, M2}, group2 = {M3, M1, M2}: M1 and M2 are
	// shared, so two replicas taking them in opposite orders can each hold one
	// and wait for the other. The member order each replica sees is set by the
	// ListGroupMembers hooks below, not by Postgres.
	m1, err := setupCore.CreateUser(ctx, &CreateUserRequest{Username: "shared-member", Email: "shared@example.com", Password: "Qr7#Kp2$Lm5@Vn9!"})
	require.NoError(t, err)
	m2, err := setupCore.CreateUser(ctx, &CreateUserRequest{Username: "group1-only", Email: "g1only@example.com", Password: "Qr7#Kp2$Lm5@Vn9!"})
	require.NoError(t, err)
	m3, err := setupCore.CreateUser(ctx, &CreateUserRequest{Username: "group2-only", Email: "g2only@example.com", Password: "Qr7#Kp2$Lm5@Vn9!"})
	require.NoError(t, err)

	group1, err := setupCore.CreateGroup(ctx, 0, &CreateGroupRequest{Name: "deadlock-group-1"})
	require.NoError(t, err)
	require.NoError(t, setupCore.AddUserToGroup(ctx, bootRes.User.ID, false, m1.ID, group1.ID, 0))
	require.NoError(t, setupCore.AddUserToGroup(ctx, bootRes.User.ID, false, m2.ID, group1.ID, 0))

	group2, err := setupCore.CreateGroup(ctx, 0, &CreateGroupRequest{Name: "deadlock-group-2"})
	require.NoError(t, err)
	require.NoError(t, setupCore.AddUserToGroup(ctx, bootRes.User.ID, false, m3.ID, group2.ID, 0))
	require.NoError(t, setupCore.AddUserToGroup(ctx, bootRes.User.ID, false, m1.ID, group2.ID, 0))
	require.NoError(t, setupCore.AddUserToGroup(ctx, bootRes.User.ID, false, m2.ID, group2.ID, 0))

	// orderedReplica hooks one replica's storage: ListGroupMembers returns the
	// members ascending or descending by ID, and every sod-grant:user key the
	// replica takes through WithNamedLock is recorded in acquisition order.
	var mu sync.Mutex
	orderedReplica := func(descending bool, taken *[]uint) *KeyorixCore {
		return NewKeyorixCore(storagetest.Hooked(localstore.NewLocalStorage(pgOpen(t, dsn)), &storagetest.StoreHooks{
			ListGroupMembers: func(next storage.Storage, ctx context.Context, groupID uint) ([]*models.User, error) {
				members, err := next.ListGroupMembers(ctx, groupID)
				slices.SortFunc(members, func(a, b *models.User) int {
					if descending {
						return cmp.Compare(b.ID, a.ID)
					}
					return cmp.Compare(a.ID, b.ID)
				})
				return members, err
			},
			WithNamedLock: func(next storage.Storage, ctx context.Context, key string, fn func(context.Context) error) error {
				var id uint
				if _, err := fmt.Sscanf(key, "sod-grant:user:%d", &id); err == nil {
					mu.Lock()
					*taken = append(*taken, id)
					mu.Unlock()
				}
				return next.WithNamedLock(ctx, key, fn)
			},
		}))
	}
	var takenA, takenB []uint
	coreA := orderedReplica(false, &takenA)
	coreB := orderedReplica(true, &takenB)

	done := make(chan struct{})
	var errA, errB error
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			errA = coreA.AssignRoleToGroup(ctx, bootRes.User.ID, group1.ID, role.ID, Scope{}, false)
		}()
		go func() {
			defer wg.Done()
			<-start
			errB = coreB.AssignGroupRoleWithExpiry(ctx, bootRes.User.ID, group2.ID, role.ID, Scope{}, time.Now().Add(time.Hour), false)
		}()
		close(start)
		wg.Wait()
	}()

	select {
	case <-done:
		require.NoError(t, errA, "group1 grant must succeed -- secrets.read completes no SoD policy")
		require.NoError(t, errB, "group2 grant must succeed -- secrets.read completes no SoD policy")
	case <-time.After(15 * time.Second):
		t.Fatal("DEADLOCK: two group-role grants sharing members M1 and M2 never completed within 15s -- " +
			"withGroupMemberSoDLocks's lock-ordering discipline is broken")
	}

	mu.Lock()
	defer mu.Unlock()
	t.Logf("sod-grant:user keys taken: A=%v B=%v", takenA, takenB)
	require.True(t, slices.Contains(takenA, m1.ID) && slices.Contains(takenA, m2.ID), "replica A must lock both shared members, or the order was never exercised: %v", takenA)
	require.True(t, slices.Contains(takenB, m1.ID) && slices.Contains(takenB, m2.ID), "replica B must lock both shared members, or the order was never exercised: %v", takenB)
	assert.True(t, slices.IsSorted(takenA), "replica A took its member locks out of ascending order: %v", takenA)
	assert.True(t, slices.IsSorted(takenB), "replica B (members listed descending) took its member locks out of ascending order: %v", takenB)

	// Effect, from a fresh connection: both group grants are live.
	verifier := localstore.NewLocalStorage(pgOpen(t, dsn))
	for _, g := range []uint{group1.ID, group2.ID} {
		roles, err := verifier.GetGroupRoles(ctx, g)
		require.NoError(t, err)
		require.True(t, slices.ContainsFunc(roles, func(r *models.Role) bool { return r.ID == role.ID }), "group %d must hold the granted role", g)
	}
}
