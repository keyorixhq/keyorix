package core

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// RACE-DUALCONTROL-1 item 3: the same role granted to a group member by two
// replicas while a third widens that role to an admin-tier permission
// (users.delete). The member already holds dcw.ledger.approve through a group
// role, and a separation-of-duties policy forbids holding it with users.delete,
// so the role is harmless before the widening and toxic for this member after
// it. Human/group path only; the agent half (requireAgentRoleNotAdministrative)
// belongs to AGENT-GATE-TAILS-1.
//
//   - widening-vs-grant: replica A's grant races replica W's widening under
//     every interleaving; replica B then grants the same role. A grant whose
//     separation-of-duties check runs after the widening committed (B always,
//     A in the serial widening-first order) must be refused, and the member
//     never holds the role twice.
//   - double-grant-after-widening: the widening commits first; A and B then
//     race the grant. Both must be refused.
//
// Not asserted (LEFTOVER, a sequential design gap rather than a race):
// AssignPermissionToRole runs no separation-of-duties check against the
// role's human holders, so a grant that committed BEFORE the widening becomes
// toxic when the widening lands. The scenario logs that state when it occurs.
func init() {
	registerGrantRace(grantRaceScenario{name: "sod-widening-vs-grant", run: func(t *testing.T, order interleaveOrder) {
		runRoleWideningRace(t, order, false)
	}})
	registerGrantRace(grantRaceScenario{name: "sod-double-grant-after-widening", run: func(t *testing.T, order interleaveOrder) {
		runRoleWideningRace(t, order, true)
	}})
}

type wideningWorld struct {
	dsn       string
	adminID   uint
	projectID uint
	memberID  uint
	roleID    uint
	adminPerm uint
}

func newWideningWorld(t *testing.T) *wideningWorld {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	ctx := context.Background()
	w := &wideningWorld{dsn: pgIsolatedSchemaDSN(t, pgTestDSN(t))}
	db := pgOpen(t, w.dsn)
	require.NoError(t, db.AutoMigrate(dualControlModels...))
	offsetSchemaSequences(t, db)
	setup := NewKeyorixCore(localstore.NewLocalStorage(db))
	setup.SetBootstrapToken("widen-race-token")
	boot, err := setup.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!",
		DisplayName: "Admin", Token: "widen-race-token",
	})
	require.NoError(t, err)
	w.adminID, w.projectID = boot.User.ID, boot.Project.ID

	member, err := setup.CreateUser(ctx, &CreateUserRequest{
		Username: "widen-member", Email: "widen-member@example.com", Password: "Qr7#Kp2$Lm5@Vn9!",
	})
	require.NoError(t, err)
	w.memberID = member.ID

	approve := models.Permission{Name: "dcw.ledger.approve", Resource: "dcw", Action: "approve"}
	view := models.Permission{Name: "dcw.ledger.view", Resource: "dcw", Action: "view"}
	require.NoError(t, db.Create(&approve).Error)
	require.NoError(t, db.Create(&view).Error)
	var admin models.Permission
	require.NoError(t, db.Where("name = ?", "users.delete").First(&admin).Error)
	w.adminPerm = admin.ID

	groupRole := models.Role{Name: "widen-group-role", NameFolded: "widen-group-role"}
	require.NoError(t, db.Create(&groupRole).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: groupRole.ID, PermissionID: approve.ID}).Error)
	target := models.Role{Name: "widen-target-role", NameFolded: "widen-target-role"}
	require.NoError(t, db.Create(&target).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: target.ID, PermissionID: view.ID}).Error)
	w.roleID = target.ID
	require.NoError(t, db.Create(&models.SoDPolicy{
		Name: "ledger-approver-vs-user-deleter", PermissionA: "dcw.ledger.approve", PermissionB: "users.delete",
	}).Error)

	scope := Scope{ProjectID: w.projectID}
	group, err := setup.CreateGroup(ctx, w.adminID, &CreateGroupRequest{Name: "widen-ledger-approvers"})
	require.NoError(t, err)
	require.NoError(t, setup.AssignRoleToGroup(ctx, w.adminID, group.ID, groupRole.ID, scope, false))
	require.NoError(t, setup.AddUserToGroup(ctx, w.adminID, false, w.memberID, group.ID, w.projectID))
	return w
}

func (w *wideningWorld) replica(t *testing.T) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	db := pgOpen(t, w.dsn)
	return NewKeyorixCore(localstore.NewLocalStorage(db)), db
}

func runRoleWideningRace(t *testing.T, order interleaveOrder, widenFirst bool) {
	ctx := context.Background()
	w := newWideningWorld(t)
	scope := Scope{ProjectID: w.projectID}
	coreA, dbA := w.replica(t)
	coreB, dbB := w.replica(t)
	coreW, dbW := w.replica(t)
	widen := func() error { return coreW.AssignPermissionToRole(ctx, w.adminID, w.roleID, w.adminPerm, false) }
	grantA := func() error { return coreA.AssignUserRole(ctx, w.adminID, w.memberID, w.roleID, scope, false) }
	grantB := func() error { return coreB.AssignUserRole(ctx, w.adminID, w.memberID, w.roleID, scope, false) }
	vdb := pgOpen(t, w.dsn)
	grants := func() int { return countUserRoleGrants(t, vdb, w.memberID, w.roleID, w.projectID) }

	if widenFirst {
		require.NoError(t, widen())
		spA := newSyncPoint(t, dbA, "assignUserRole", "create", "user_roles")
		spB := newSyncPoint(t, dbB, "assignUserRole", "create", "user_roles")
		res := runInterleavingTimeout(t, order, spA, spB, grantA, grantB, raceInterleaveArrival)
		t.Logf("%s", res)
		require.Error(t, res.ErrA, "replica A granted a role whose committed widening completes a separation-of-duties policy")
		require.Error(t, res.ErrB, "replica B granted a role whose committed widening completes a separation-of-duties policy")
		require.ErrorContains(t, res.ErrA, "separation-of-duties")
		require.ErrorContains(t, res.ErrB, "separation-of-duties")
		require.Equal(t, 0, grants(), "the member holds the widened role despite the policy")
		return
	}

	var clock atomic.Int32
	var seqA, seqW int32
	opA := func() error { err := grantA(); seqA = clock.Add(1); return err }
	opW := func() error { err := widen(); seqW = clock.Add(1); return err }
	spA := newSyncPoint(t, dbA, "assignUserRole", "create", "user_roles")
	spW := newSyncPoint(t, dbW, "AssignPermissionToRole", "create", "role_permissions")
	res := runInterleavingTimeout(t, order, spA, spW, opA, opW, raceInterleaveArrival)
	t.Logf("%s", res)
	require.NoError(t, res.ErrB, "the widening itself must succeed")

	// B's check always runs after the widening committed.
	errB := grantB()
	require.Error(t, errB, "replica B granted the widened role after the widening committed")
	final := grants()
	require.LessOrEqual(t, final, 1, "the member holds the role twice")

	if order == orderSerialBA {
		// A's whole operation, its checks included, ran after W committed.
		require.Error(t, res.ErrA, "replica A's check ran after the widening committed and still granted")
		require.ErrorContains(t, res.ErrA, "separation-of-duties")
	}
	if res.ErrA == nil {
		require.Equal(t, 1, final)
		require.NotEqual(t, orderSerialBA, order)
		t.Logf("LEFTOVER (not a race): A's grant committed (seq %d) on a check made before the widening (seq %d) "+
			"committed; the widening is not separation-of-duties-checked against the role's human holders, "+
			"so the member now holds dcw.ledger.approve + users.delete", seqA, seqW)
	} else {
		require.ErrorContains(t, res.ErrA, "separation-of-duties")
		require.Equal(t, 0, final, "A was refused and B was refused, yet the member holds the role")
		require.ErrorContains(t, errB, "separation-of-duties")
	}
}
