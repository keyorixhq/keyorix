package core

// last_admin_every_path_cross_replica_postgres_test.go — SCIM-LASTADMIN-PG-1:
// one cross-replica PostgreSQL race per entry point that can remove one of the
// install's last global administrators (INV-CORE-15). Each path runs
// lastAdminPathPGIterations times; every iteration has a fresh database
// holding the production schema and exactly two global admin routes, and two
// replicas (own *gorm.DB pool, LocalStorage and KeyorixCore each) remove one
// route each at the same time. Exactly one removal must commit, the other must
// be the path's last-admin refusal, and exactly one live global admin must be
// left, counted by SQL on a third connection without core's own guard code.
//
// lastAdminLockSitePaths (last_admin_every_path_lock_sites_test.go) ties every
// function in this package that takes lastAdminGuardLockKey to a path here, so
// a new removal path cannot land without a row in this table.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

// lastAdminPathPGIterations is how many fresh two-admin installs each path is
// raced on (brief SCIM-LASTADMIN-PG-1).
const lastAdminPathPGIterations = 20

// lastAdminPathPeerWait is how long the replica parked first at its write waits
// for the other to park at its own. A replica whose last-admin serialization
// is missing gets there in milliseconds (a few reads); with the serialization
// in place it never does, so this bounds each iteration of the fixed path.
const lastAdminPathPeerWait = 750 * time.Millisecond

// lastAdminRouteShape is how each of the two admins holds the admin role.
type lastAdminRouteShape int

const (
	routeDirectGrant lastAdminRouteShape = iota // user_roles row at global scope
	routeGroupGrant                             // member of a group whose group_roles row is global admin
	routeSCIMGroup                              // routeGroupGrant with a SCIM-managed group
)

// lastAdminRoute is one admin route of the fixture.
type lastAdminRoute struct {
	userID   uint
	username string
	groupID  uint // routeGroupGrant / routeSCIMGroup only
	group    string
}

// lastAdminPGFixture is one fresh install with exactly two admin routes.
type lastAdminPGFixture struct {
	dsn       string
	adminRole uint
	projectID uint
	routes    [2]lastAdminRoute
}

// lastAdminPGPath is one entry point that can remove an admin route.
type lastAdminPGPath struct {
	name  string // production entry point; also the sync point's name
	shape lastAdminRouteShape
	// kind and table name the first write the path makes after its last-admin
	// check, inside the transaction that removes the route: the sync point
	// parks the replica there. The first replica must reach it on every
	// iteration (it is the one that commits), so a wrong pair fails loudly.
	kind, table string
	// op removes route own; other is the second route (some paths need an
	// admin actor, which is the other admin, as in a real two-admin install).
	op func(ctx context.Context, c *KeyorixCore, f *lastAdminPGFixture, own, other lastAdminRoute) error
	// refusal is the error the losing replica must return (errors.Is).
	refusal error
	// refusalText is used instead of refusal for a path whose last-admin
	// refusal wraps no sentinel; it must appear in the error text.
	refusalText string
}

// lastAdminGroupRoleRefusalText is guardLastGlobalAdminGroupRoleOn's refusal
// (authz.go), a plain fmt.Errorf with no sentinel to match with errors.Is.
const lastAdminGroupRoleRefusalText = "the install would be left with no install administrator at the global scope"

// refused reports whether err is p's last-admin refusal.
func (p lastAdminPGPath) refused(err error) bool {
	if p.refusalText != "" {
		return err != nil && strings.Contains(err.Error(), p.refusalText)
	}
	return errors.Is(err, p.refusal)
}

// wantRefusal names p's refusal for failure messages.
func (p lastAdminPGPath) wantRefusal() string {
	if p.refusalText != "" {
		return p.refusalText
	}
	return p.refusal.Error()
}

func lastAdminPGPaths() []lastAdminPGPath {
	inactive := false
	return []lastAdminPGPath{
		{name: "SuspendUser", shape: routeDirectGrant, kind: "update", table: "users", refusal: ErrLastAdminDeactivation,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, other lastAdminRoute) error {
				return c.SuspendUser(ctx, other.userID, own.userID)
			}},
		{name: "UpdateUser", shape: routeDirectGrant, kind: "update", table: "users", refusal: ErrLastAdminDeactivation,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, other lastAdminRoute) error {
				_, err := c.UpdateUser(ctx, &UpdateUserRequest{ID: own.userID, ActorID: other.userID, IsActive: &inactive})
				return err
			}},
		{name: "DeleteUser", shape: routeDirectGrant, kind: "update", table: "users", refusal: ErrLastAdminDeactivation,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, other lastAdminRoute) error {
				return c.DeleteUser(ctx, other.userID, own.userID)
			}},
		{name: "MigrateUserToMachine", shape: routeDirectGrant, kind: "update", table: "users", refusal: ErrLastAdminDeactivation,
			op: func(ctx context.Context, c *KeyorixCore, f *lastAdminPGFixture, own, other lastAdminRoute) error {
				_, err := c.MigrateUserToMachine(ctx, own.username, f.projectID, "", "bot-"+own.username, other.userID, 0, true)
				return err
			}},
		{name: "UpdateSCIMUser", shape: routeDirectGrant, kind: "update", table: "users", refusal: ErrLastAdminDeactivation,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, _ lastAdminRoute) error {
				_, err := c.UpdateSCIMUser(ctx, 0, own.userID, nil, nil, &inactive)
				return err
			}},
		{name: "DeprovisionSCIMUser", shape: routeDirectGrant, kind: "update", table: "users", refusal: ErrLastAdminDeactivation,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, _ lastAdminRoute) error {
				return c.DeprovisionSCIMUser(ctx, 0, own.userID)
			}},
		{name: "RemoveUserRole", shape: routeDirectGrant, kind: "delete", table: "user_roles", refusal: storage.ErrWouldStrandLastAdmin,
			op: func(ctx context.Context, c *KeyorixCore, f *lastAdminPGFixture, own, _ lastAdminRoute) error {
				return c.RemoveUserRole(ctx, 0, own.userID, f.adminRole, Scope{})
			}},
		{name: "SetUserRoles", shape: routeDirectGrant, kind: "delete", table: "user_roles", refusal: storage.ErrWouldStrandLastAdmin,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, _ lastAdminRoute) error {
				return c.SetUserRoles(ctx, 0, own.userID, []uint{}, Scope{}, false)
			}},
		{name: "RemoveRoleFromGroup", shape: routeGroupGrant, kind: "delete", table: "group_roles", refusalText: lastAdminGroupRoleRefusalText,
			op: func(ctx context.Context, c *KeyorixCore, f *lastAdminPGFixture, own, _ lastAdminRoute) error {
				return c.RemoveRoleFromGroup(ctx, 0, own.groupID, f.adminRole, Scope{})
			}},
		{name: "DeleteGroup", shape: routeGroupGrant, kind: "delete", table: "groups", refusal: ErrLastAdminGroupGuard,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, _ lastAdminRoute) error {
				return c.DeleteGroup(ctx, 0, own.groupID)
			}},
		{name: "RemoveUserFromGroup", shape: routeGroupGrant, kind: "delete", table: "user_groups", refusal: storage.ErrWouldStrandLastAdmin,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, _ lastAdminRoute) error {
				return c.RemoveUserFromGroup(ctx, 0, own.userID, own.groupID, 0)
			}},
		{name: "PatchSCIMGroup", shape: routeSCIMGroup, kind: "delete", table: "user_groups", refusal: storage.ErrWouldStrandLastAdmin,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, _ lastAdminRoute) error {
				_, err := c.PatchSCIMGroup(ctx, 0, own.groupID, nil, nil, []uint{own.userID})
				return err
			}},
		{name: "ReplaceSCIMGroup", shape: routeSCIMGroup, kind: "delete", table: "user_groups", refusal: storage.ErrWouldStrandLastAdmin,
			op: func(ctx context.Context, c *KeyorixCore, _ *lastAdminPGFixture, own, _ lastAdminRoute) error {
				_, err := c.ReplaceSCIMGroup(ctx, 0, own.groupID, own.group, []uint{})
				return err
			}},
	}
}

// TestLastAdmin_EveryRemovalPath_CrossReplicaPostgres races every path in
// lastAdminPGPaths on two replicas. See the file comment.
//
// The interleaving is forced, not left to the scheduler: a one-shot GORM
// callback on each replica's own connection parks it at the path's first
// write after its last-admin check. If both replicas park there, both passed
// the check while the other admin was still live (the bypass window) and the
// iteration fails. If the second does not arrive within lastAdminPathPeerWait
// (it is waiting on the named lock or on the grant rows the first holds), the
// first is released alone and the second then checks against its commit.
//
// SQLite: skipped (needs KEYORIX_TEST_PG_DSN). There the named lock is an
// in-process mutex and both replicas would be one process.
func TestLastAdmin_EveryRemovalPath_CrossReplicaPostgres(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)
	for _, p := range lastAdminPGPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			var winsA, winsB int
			for iter := range lastAdminPathPGIterations {
				// One subtest per iteration, so its cloned database and pools
				// are dropped before the next one is created: a path's 20
				// databases alive at once filled a shared server's disk.
				ok := t.Run(fmt.Sprintf("iter_%02d", iter), func(t *testing.T) {
					o := runLastAdminPathRace(t, base, p, iter, nil)
					for _, v := range o.violations(p) {
						t.Errorf("iteration %d: %s", iter, v)
					}
					if o.errA == nil {
						winsA++
					} else {
						winsB++
					}
				})
				if !ok {
					return
				}
			}
			t.Logf("%s: %d iterations, replica A won %d, replica B won %d", p.name, lastAdminPathPGIterations, winsA, winsB)
		})
	}
}

// lastAdminRaceOutcome is what one iteration observed.
type lastAdminRaceOutcome struct {
	bothPastCheck bool  // both replicas parked at their write at once
	live          int64 // live global admins afterwards (SQL oracle)
	errA, errB    error // replica A removed route 0, replica B route 1
}

// violations lists every way o breaks the invariant for p; empty means the
// iteration kept it.
func (o lastAdminRaceOutcome) violations(p lastAdminPGPath) []string {
	var v []string
	if o.bothPastCheck {
		v = append(v, fmt.Sprintf("LAST-ADMIN BYPASS WINDOW: both replicas passed the last-admin check of %s before either wrote "+
			"(errA=%v errB=%v)", p.name, o.errA, o.errB))
	}
	if o.live != 1 {
		v = append(v, fmt.Sprintf("%d live global admins after two concurrent cross-replica %s calls, want exactly 1 "+
			"(errA=%v errB=%v)", o.live, p.name, o.errA, o.errB))
	}
	// Exactly one call commits and the other is the guard's refusal: two
	// failures (a storage error on both) would leave both admins and prove
	// nothing about the guard.
	switch {
	case o.errA == nil && o.errB == nil:
		v = append(v, fmt.Sprintf("both %s calls succeeded", p.name))
	case o.errA == nil:
		if !p.refused(o.errB) {
			v = append(v, fmt.Sprintf("the losing %s (replica B) must be refused with %q, got: %v", p.name, p.wantRefusal(), o.errB))
		}
	case o.errB == nil:
		if !p.refused(o.errA) {
			v = append(v, fmt.Sprintf("the losing %s (replica A) must be refused with %q, got: %v", p.name, p.wantRefusal(), o.errA))
		}
	default:
		v = append(v, fmt.Sprintf("both %s calls failed, so neither admin was removed and the guard was never decisive "+
			"(errA=%v errB=%v)", p.name, o.errA, o.errB))
	}
	return v
}

// runLastAdminPathRace runs one iteration of p. wrap, when not nil, wraps each
// replica's storage (the calibration's mutant); the sync points stay on the
// replicas' own connections either way.
func runLastAdminPathRace(t *testing.T, base string, p lastAdminPGPath, iter int, wrap func(storage.Storage) storage.Storage) lastAdminRaceOutcome {
	t.Helper()
	ctx := context.Background()
	f := newLastAdminPGFixture(t, base, p.shape)

	dbA, dbB := pgOpen(t, f.dsn), pgOpen(t, f.dsn)
	defer closePG(dbA)
	defer closePG(dbB)
	stA, stB := storage.Storage(localstore.NewLocalStorage(dbA)), storage.Storage(localstore.NewLocalStorage(dbB))
	if wrap != nil {
		stA, stB = wrap(stA), wrap(stB)
	}
	coreA, coreB := NewKeyorixCore(stA), NewKeyorixCore(stB)
	spA := newSyncPoint(t, dbA, p.name, p.kind, p.table)
	spB := newSyncPoint(t, dbB, p.name, p.kind, p.table)
	// Release both on every exit path: a parked op holds a pooled connection
	// the deferred closes would wait for.
	defer func() { spA.resume(); spB.resume(); spA.remove(); spB.remove() }()
	spA.arm()
	spB.arm()

	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- p.op(ctx, coreA, f, f.routes[0], f.routes[1]) }()
	go func() { errB <- p.op(ctx, coreB, f, f.routes[1], f.routes[0]) }()

	var first, second *syncPoint
	var firstErr, secondErr chan error
	select {
	case <-spA.arrived:
		first, second, firstErr, secondErr = spA, spB, errA, errB
	case <-spB.arrived:
		first, second, firstErr, secondErr = spB, spA, errB, errA
	case err := <-errA:
		t.Fatalf("iteration %d: replica A returned before reaching its %s %s (sync point %s), so the forced interleaving never ran: %v",
			iter, p.kind, p.table, spA.name, err)
	case err := <-errB:
		t.Fatalf("iteration %d: replica B returned before reaching its %s %s (sync point %s), so the forced interleaving never ran: %v",
			iter, p.kind, p.table, spB.name, err)
	case <-time.After(syncPointArrivalTimeout):
		t.Fatalf("iteration %d: neither replica reached its %s %s (sync point %s)", iter, p.kind, p.table, spA.name)
	}
	bothPastCheck := second.waitArrive(lastAdminPathPeerWait)
	first.resume()
	if bothPastCheck {
		second.resume()
	}
	firstGot := <-firstErr
	var secondGot error
	if bothPastCheck {
		secondGot = <-secondErr
	} else {
		// Held off by the first replica: it refuses before writing, or parks at
		// its write (its own removal, which the oracle below then reports).
		select {
		case secondGot = <-secondErr:
		case <-second.arrived:
			second.resume()
			secondGot = <-secondErr
		case <-time.After(syncPointArrivalTimeout):
			t.Fatalf("iteration %d: the second replica neither finished nor reached its %s %s", iter, p.kind, p.table)
		}
	}
	gotA, gotB := firstGot, secondGot
	if first == spB {
		gotA, gotB = secondGot, firstGot
	}
	failOnMissingRelation(t, p.name, gotA, gotB)
	if isConnectionError(gotA) || isConnectionError(gotB) {
		t.Fatalf("iteration %d: a connection-level error is not a guard refusal (errA=%v errB=%v)", iter, gotA, gotB)
	}

	return lastAdminRaceOutcome{bothPastCheck: bothPastCheck, live: countLiveGlobalAdmins(t, f.dsn), errA: gotA, errB: gotB}
}

// newLastAdminPGFixture builds a fresh install (production schema, bootstrap
// admin) with exactly two global admin routes of the given shape: it adds the
// two routes and then removes the bootstrap admin's own grant.
func newLastAdminPGFixture(t *testing.T, base string, shape lastAdminRouteShape) *lastAdminPGFixture {
	t.Helper()
	ctx := context.Background()
	f := &lastAdminPGFixture{dsn: pgMigratedDatabaseDSN(t, base)}
	setupDB := pgOpen(t, f.dsn)
	defer closePG(setupDB)
	setup := NewKeyorixCore(localstore.NewLocalStorage(setupDB))
	setup.SetBootstrapToken("last-admin-path-token")
	boot, err := setup.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "lapboot", Email: "lapboot@example.com", Password: "Xk7#Qp2$Rn5@Wv9!",
		DisplayName: "Install Owner", Token: "last-admin-path-token",
	})
	require.NoError(t, err)
	role, err := setup.Storage().GetRoleByName(ctx, "admin")
	require.NoError(t, err)
	require.True(t, role.BypassesPermissionChecks, "the seeded admin role must confer the admin bypass")
	f.adminRole = role.ID

	proj := models.Project{Name: "lap-project"}
	require.NoError(t, setupDB.Create(&proj).Error)
	f.projectID = proj.ID

	for i := range f.routes {
		name := fmt.Sprintf("lap-admin-%d", i+1)
		u := models.User{
			Username: name, UsernameFolded: name, Email: name + "@example.com", EmailFolded: name + "@example.com",
			IsActive: true, AccountState: AccountActive, ExternalID: "ext-" + name,
		}
		require.NoError(t, setupDB.Create(&u).Error)
		r := lastAdminRoute{userID: u.ID, username: name}
		switch shape {
		case routeDirectGrant:
			require.NoError(t, setupDB.Create(&models.UserRole{UserID: u.ID, RoleID: role.ID}).Error)
		case routeGroupGrant, routeSCIMGroup:
			r.group = fmt.Sprintf("lap-admins-%d", i+1)
			g := models.Group{Name: r.group, NameFolded: r.group, SCIMManaged: shape == routeSCIMGroup}
			require.NoError(t, setupDB.Create(&g).Error)
			r.groupID = g.ID
			require.NoError(t, setupDB.Create(&models.GroupRole{GroupID: g.ID, RoleID: role.ID}).Error)
			require.NoError(t, setupDB.Create(&models.UserGroup{UserID: u.ID, GroupID: g.ID}).Error)
		}
		f.routes[i] = r
	}
	require.NoError(t, setup.RemoveUserRole(ctx, boot.User.ID, boot.User.ID, role.ID, Scope{}))
	require.Equal(t, int64(2), countLiveGlobalAdmins(t, f.dsn), "the fixture must leave exactly the two raced admins")
	return f
}

// countLiveGlobalAdmins counts, on a fresh connection, the users that are a
// live global administrator: not deleted, active, not suspended or
// deprovisioned, holding an admin-bypass role at global scope directly or
// through a global membership of a live group. Plain SQL, so the oracle does
// not share code with the guards it checks.
func countLiveGlobalAdmins(t *testing.T, dsn string) int64 {
	t.Helper()
	db := pgOpen(t, dsn)
	defer closePG(db)
	var n int64
	require.NoError(t, db.Raw(lastAdminLiveCountSQL, AccountSuspended, AccountDeprovisioned).Scan(&n).Error)
	return n
}

const lastAdminLiveCountSQL = `
SELECT COUNT(*) FROM users u
WHERE u.deleted_at IS NULL AND u.is_active AND u.account_state NOT IN (?, ?)
  AND (
    EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
            WHERE ur.user_id = u.id AND ur.project_id = 0 AND ur.environment_id = 0
              AND r.bypasses_permission_checks
              AND (ur.expires_at IS NULL OR ur.expires_at > now()))
    OR EXISTS (SELECT 1 FROM user_groups ug
               JOIN groups g ON g.id = ug.group_id AND g.deleted_at IS NULL
               JOIN group_roles gr ON gr.group_id = g.id AND gr.project_id = 0 AND gr.environment_id = 0
               JOIN roles r ON r.id = gr.role_id
               WHERE ug.user_id = u.id AND ug.project_id = 0 AND r.bypasses_permission_checks
                 AND (gr.expires_at IS NULL OR gr.expires_at > now()))
  )`
