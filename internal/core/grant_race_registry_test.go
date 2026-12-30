package core

// grant_race_registry_test.go — RACE-DUALCONTROL-1's registry of forced
// cross-replica grant races (internal/core/REGISTRY-ENTRIES.md).
//
// Each scenario lives in its own grant_race_entry_<slug>_test.go file and
// registers itself from init(); TestGrantRace_CrossReplicaPostgres drives every
// registered scenario through all six legal interleavings of its two
// operations (allInterleavings, interleave_sync_points_test.go), each on a
// fresh Postgres schema with one independent *gorm.DB per replica. Two PRs that
// each add a scenario touch two different files.
//
// Most scenarios are dual-control (M-of-K) access-request approvals, described
// as data (dualControlCase) and judged by one oracle (checkDualControlOutcome),
// so a new threshold or racer shape is a few lines, not a new harness. A
// scenario that needs its own world (the role-widening race) supplies run
// itself.

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// grantRaceScenario is one registered race. run drives it under one ordering
// on its own schema and asserts the effects.
type grantRaceScenario struct {
	name string
	run  func(t *testing.T, order interleaveOrder)
}

// grantRaceScenarios is filled by registerGrantRace calls in the entry files.
// Empty on purpose: never add a row here.
var grantRaceScenarios = []grantRaceScenario{}

// registerGrantRace adds s to grantRaceScenarios. A duplicate name panics at
// package init.
func registerGrantRace(s grantRaceScenario) {
	for _, have := range grantRaceScenarios {
		if have.name == s.name {
			panic(fmt.Sprintf("registerGrantRace: duplicate scenario %q", s.name))
		}
	}
	grantRaceScenarios = append(grantRaceScenarios, s)
}

// dualControlScenario registers c under name.
func registerDualControlRace(name string, c dualControlCase) {
	registerGrantRace(grantRaceScenario{name: name, run: func(t *testing.T, order interleaveOrder) {
		runDualControlCase(t, c, order)
	}})
}

// TestGrantRace_CrossReplicaPostgres runs every registered scenario under every
// legal interleaving. Postgres only (KEYORIX_TEST_PG_DSN).
func TestGrantRace_CrossReplicaPostgres(t *testing.T) {
	t.Parallel()
	pgTestDSN(t)
	require.NotEmpty(t, grantRaceScenarios, "no grant race scenario registered")
	scenarios := slices.Clone(grantRaceScenarios)
	slices.SortFunc(scenarios, func(a, b grantRaceScenario) int {
		switch {
		case a.name < b.name:
			return -1
		case a.name > b.name:
			return 1
		}
		return 0
	})
	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			for _, order := range allInterleavings {
				t.Run(string(order), func(t *testing.T) {
					t.Parallel()
					s.run(t, order)
				})
			}
		})
	}
}

// --- dual control -------------------------------------------------------------

// dcKind is what one racing replica does.
type dcKind int

const (
	// dcApprove: approver `who` approves the request (dcRequester: the
	// requester tries to approve their own request).
	dcApprove dcKind = iota
	// dcRevokeRole: an administrator removes approver `who`'s roles.assign role
	// at the project (RemoveUserRole).
	dcRevokeRole
	// dcSuspend: an administrator suspends approver `who` (SuspendUser).
	dcSuspend
	// dcDelete: an administrator deletes approver `who` (DeleteUser).
	dcDelete
)

// dcRequester as a `who` names the requester instead of an approver.
const dcRequester = -1

// dcOp is one racing replica's operation.
type dcOp struct {
	kind dcKind
	who  int
}

// dualControlCase is a dual-control race as data: a required-of-N policy,
// approvers approvers (indexes 0..approvers-1), the approvals seeded one after
// another before the race, and the two racing operations.
type dualControlCase struct {
	required  int
	approvers int
	seed      []int
	a, b      dcOp
}

// dcWorld is one scenario's schema: a project, the requester (target), the
// approvers (each holding project_viewer and a roles.assign role at the
// project, so each passes the grant ceiling for project_viewer) and one pending
// request for project_viewer.
type dcWorld struct {
	dsn          string
	required     int
	adminID      uint
	projectID    uint
	target       *models.User
	approvers    []*models.User
	approverRole models.Role
	viewerRoleID uint
	reqID        uint
}

// grantRaceIDBase hands each world a distinct id range (offsetSchemaSequences).
var grantRaceIDBase atomic.Int64

// offsetSchemaSequences restarts every id sequence of db's (isolated) schema at
// a base no other world in this process uses, offset by a random amount so a
// concurrent test process does not line up either. The named locks are
// Postgres advisory locks, which are DATABASE-wide and keyed by ids
// (dual-control-approval:request:<id>, sod-grant:user:<id>): two schemas both
// holding request 1 and user 3 share those locks, so parallel worlds would
// serialize on, and park inside, each other's sync points.
func offsetSchemaSequences(t *testing.T, db *gorm.DB) {
	t.Helper()
	// Stays below 2^31, in case a column somewhere is a 4-byte integer.
	base := 1_000_000 + rand.Int64N(900)*2_000_000 + grantRaceIDBase.Add(1)*10_000
	var seqs []string
	require.NoError(t, db.Raw("SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema = current_schema()").
		Scan(&seqs).Error)
	require.NotEmpty(t, seqs, "no id sequences in the isolated schema")
	for _, s := range seqs {
		require.NoError(t, db.Exec(fmt.Sprintf("ALTER SEQUENCE %q RESTART WITH %d", s, base)).Error)
	}
}

func newDCWorld(t *testing.T, c dualControlCase) *dcWorld {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	ctx := context.Background()
	w := &dcWorld{dsn: pgIsolatedSchemaDSN(t, pgTestDSN(t)), required: c.required}
	db := pgOpen(t, w.dsn)
	require.NoError(t, db.AutoMigrate(dualControlModels...))
	offsetSchemaSequences(t, db)
	setup := NewKeyorixCore(localstore.NewLocalStorage(db))
	setup.SetBootstrapToken("dc-race-token")
	setup.SetDualControlPolicy(c.required)
	boot, err := setup.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!",
		DisplayName: "Admin", Token: "dc-race-token",
	})
	require.NoError(t, err)
	w.adminID, w.projectID = boot.User.ID, boot.Project.ID
	scope := Scope{ProjectID: w.projectID}

	w.target, err = setup.CreateUser(ctx, &CreateUserRequest{
		Username: "dcr-target", Email: "dcr-target@example.com", Password: "Qr7#Kp2$Lm5@Vn9!",
	})
	require.NoError(t, err)
	viewer, err := setup.Storage().GetRoleByName(ctx, "project_viewer")
	require.NoError(t, err)
	w.viewerRoleID = viewer.ID
	for i := range c.approvers {
		u, err := setup.CreateUser(ctx, &CreateUserRequest{
			Username: fmt.Sprintf("dcr-approver-%d", i), Email: fmt.Sprintf("dcr-approver-%d@example.com", i),
			Password: "Qr7#Kp2$Lm5@Vn9!",
		})
		require.NoError(t, err)
		require.NoError(t, setup.Storage().AssignRole(ctx, u.ID, viewer.ID, scope))
		w.approvers = append(w.approvers, u)
	}
	grantRolesAssignAt(t, setup, db, scope, w.approvers...)
	require.NoError(t, db.Where("name = ?", "dc-race-approver").First(&w.approverRole).Error)

	req, err := setup.RequestProjectAccess(ctx, w.projectID, w.target.ID, "project_viewer", "dual-control race")
	require.NoError(t, err)
	w.reqID = req.ID
	for _, i := range c.seed {
		_, err := setup.ApproveAccessRequestWithExpiry(ctx, w.projectID, w.reqID, w.approvers[i].ID, 0, "", 0)
		require.NoError(t, err, "seed approval by approver %d", i)
	}
	return w
}

// replica opens an independent connection and core into the world's schema.
// The dual-control policy is an in-memory core field, so every replica sets it.
func (w *dcWorld) replica(t *testing.T) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	db := pgOpen(t, w.dsn)
	c := NewKeyorixCore(localstore.NewLocalStorage(db))
	c.SetDualControlPolicy(w.required)
	return c, db
}

func (w *dcWorld) userID(who int) uint {
	if who == dcRequester {
		return w.target.ID
	}
	return w.approvers[who].ID
}

// dcOutcome is one racing operation's result. seq is its completion order
// (1 = finished first). The driver never lets the two operations finish at the
// same time (it releases one write, waits for that operation to return, then
// releases the other), and each commits before it returns, so seq is the
// commit order.
type dcOutcome struct {
	op  dcOp
	err error
	req *models.AccessRequest
	seq int32
}

// opFunc returns the closure the driver runs for o on replica c, and the sync
// point it pauses at (nil: run whole in its slot). An approval pauses after its
// count, before its first write (the approval row below the threshold, the
// grant at it). The requester's approval is refused before any write and the
// revocations are run whole: the window that matters is the approval's.
func (w *dcWorld) opFunc(t *testing.T, c *KeyorixCore, db *gorm.DB, o dcOp, out *dcOutcome, clock *atomic.Int32) (func() error, *syncPoint) {
	t.Helper()
	ctx := context.Background()
	out.op = o
	done := func(err error) error {
		out.err = err
		out.seq = clock.Add(1)
		return err
	}
	var sp *syncPoint
	if o.kind == dcApprove && o.who != dcRequester {
		sp = newSyncPointOnTables(t, db, "approveAccessRequestWithExpiryLocked", "create", "access_request_approvals", "user_roles")
	}
	who := w.userID(o.who)
	switch o.kind {
	case dcApprove:
		return func() error {
			req, err := c.ApproveAccessRequestWithExpiry(ctx, w.projectID, w.reqID, who, 0, "", 0)
			out.req = req
			return done(err)
		}, sp
	case dcRevokeRole:
		return func() error {
			return done(c.RemoveUserRole(ctx, w.adminID, who, w.approverRole.ID, Scope{ProjectID: w.projectID}))
		}, nil
	case dcSuspend:
		return func() error { return done(c.SuspendUser(ctx, w.adminID, who)) }, nil
	case dcDelete:
		return func() error { return done(c.DeleteUser(ctx, w.adminID, who)) }, nil
	}
	t.Fatalf("unknown dcKind %d", o.kind)
	return nil, nil
}

// runDualControlCase builds c's world, races c.a (replica A) against c.b
// (replica B) under order, and judges the result.
func runDualControlCase(t *testing.T, c dualControlCase, order interleaveOrder) {
	w := newDCWorld(t, c)
	coreA, dbA := w.replica(t)
	coreB, dbB := w.replica(t)
	var clock atomic.Int32
	var outA, outB dcOutcome
	opA, spA := w.opFunc(t, coreA, dbA, c.a, &outA, &clock)
	opB, spB := w.opFunc(t, coreB, dbB, c.b, &outB, &clock)
	res := runInterleavingTimeout(t, order, spA, spB, opA, opB, raceInterleaveArrival)
	t.Logf("%s", res)
	checkDualControlOutcome(t, w, c, []*dcOutcome{&outA, &outB})
}

// checkDualControlOutcome is the dual-control oracle. It reads the final rows
// from a fresh connection and asserts, whatever the interleaving:
//
//  1. at most one grant of the requested role exists;
//  2. no approval row names the requester, and no approver has two rows;
//  3. a grant exists only on an approved request, the approval that granted it
//     counted exactly `required` approvals, and at least `required` DISTINCT
//     approvers were still eligible when it committed (an approver whose
//     revocation committed before the grant does not count);
//  4. no stranding or over-count: without a revocation, the request is granted
//     exactly when the distinct non-requester approvers who tried reach the
//     threshold, holding exactly `required` approval rows (never K+1), and
//     otherwise stays pending with one row per distinct approver; with a
//     revocation, the grant lands exactly when the approval committed first.
func checkDualControlOutcome(t *testing.T, w *dcWorld, c dualControlCase, outs []*dcOutcome) {
	t.Helper()
	ctx := context.Background()
	vdb := pgOpen(t, w.dsn)
	v := localstore.NewLocalStorage(vdb)
	final, err := v.GetAccessRequest(ctx, w.reqID)
	require.NoError(t, err)
	approvals, err := v.ListAccessRequestApprovals(ctx, w.reqID)
	require.NoError(t, err)
	grants := countUserRoleGrants(t, vdb, w.target.ID, w.viewerRoleID, w.projectID)
	t.Logf("final: state=%s approvals=%d grants=%d", final.State, len(approvals), grants)

	// (1)
	require.LessOrEqual(t, grants, 1, "the requested role was granted more than once")

	// (2)
	seen := map[[2]uint]bool{}
	for _, a := range approvals {
		require.NotEqual(t, w.target.ID, a.ApproverID, "the requester was recorded as an approver of their own request")
		k := [2]uint{a.ApproverID, a.ApproverMachineIdentityID}
		require.False(t, seen[k], "approver %d has two approval rows", a.ApproverID)
		seen[k] = true
	}

	var revoke, approve *dcOutcome
	for _, o := range outs {
		if o.op.kind == dcApprove && o.op.who == dcRequester {
			require.Error(t, o.err, "the requester's own approval must be refused")
		}
		if o.op.kind != dcApprove {
			require.NoError(t, o.err, "the administrator's revocation must succeed")
			revoke = o
		} else if o.op.who != dcRequester {
			approve = o
		}
	}

	// (3)
	if grants == 1 {
		require.Equal(t, AccessRequestApproved, final.State, "a grant exists but the request is not approved")
		var winner *dcOutcome
		for _, o := range outs {
			if o.op.kind == dcApprove && o.err == nil && o.req != nil && o.req.State == AccessRequestApproved {
				winner = o
			}
		}
		require.NotNil(t, winner, "a grant exists but no racing approval reports granting it")
		require.Equal(t, c.required, winner.req.ApprovalsReceived, "the granting approval counted the wrong number of approvals")
		revoked := map[uint]bool{}
		if revoke != nil && revoke.seq < winner.seq {
			revoked[w.userID(revoke.op.who)] = true
		}
		eligible := map[uint]bool{}
		for _, a := range approvals {
			if !revoked[a.ApproverID] && a.ApproverID != w.target.ID {
				eligible[a.ApproverID] = true
			}
		}
		require.GreaterOrEqual(t, len(eligible), c.required,
			"granted with fewer than %d distinct approvers still eligible at grant time (approvals %v, revoked before the grant %v)",
			c.required, approverIDs(approvals), revoked)
	} else {
		require.NotEqual(t, AccessRequestApproved, final.State, "the request is approved but holds no grant")
	}

	// (4)
	if revoke == nil {
		tried := map[int]bool{}
		for _, i := range c.seed {
			tried[i] = true
		}
		for _, o := range []dcOp{c.a, c.b} {
			if o.kind == dcApprove && o.who != dcRequester {
				tried[o.who] = true
			}
		}
		if len(tried) >= c.required {
			require.Equal(t, 1, grants, "%d distinct approvers approved a %d-of-N request and it was not granted (stranded)", len(tried), c.required)
			require.Len(t, approvals, c.required, "a granted %d-of-N request must hold exactly %d approval rows", c.required, c.required)
		} else {
			require.Equal(t, 0, grants, "only %d distinct approvers approved a %d-of-N request, yet it was granted", len(tried), c.required)
			require.Equal(t, AccessRequestPending, final.State)
			require.Len(t, approvals, len(tried), "one approval row per distinct approver")
		}
		return
	}
	require.NotNil(t, approve, "a revocation scenario needs a racing approval")
	if approve.seq < revoke.seq {
		require.Equal(t, 1, grants, "the approval committed before the revocation, with the threshold met, and must have granted")
	} else {
		require.Equal(t, 0, grants, "the revoked approver was counted: the approval committed after the revocation and still granted")
	}
}

func approverIDs(approvals []*models.AccessRequestApproval) []uint {
	ids := make([]uint, 0, len(approvals))
	for _, a := range approvals {
		ids = append(ids, a.ApproverID)
	}
	return ids
}
