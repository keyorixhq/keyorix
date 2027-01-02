package core

// ACCOUNT-STATE-TAILS-1 (ADR-139, FABLE-INFOSEC-RACE-1 remainder): a grant made
// by a human actor checks that the actor's account is still usable
// (requireActorActive) before its transaction. A SuspendUser of the actor that
// commits between that read and the grant's transaction is a restricting
// decision; the grant is the permitting write, and under ADR-139 the
// restriction wins. Each case forces the interleaving read -> SuspendUser(actor)
// commits on replica B -> the grant's transaction on replica A, over two
// independent connection pools into one database (SQLite shared file with the
// production pragmas, and PostgreSQL when KEYORIX_TEST_PG_DSN is set). The
// suspension must stand and nothing of the grant may land.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// actorGrantWorld is one case's fixture: an actor holding the global admin role
// and project_admin at the fixture project (so every grant below is within its
// ceiling and owner rules), a target user, a project_viewer role, a group and a
// machine identity of the fixture project, and a secret the actor owns.
type actorGrantWorld struct {
	f             *ctaReview
	actor, target *models.User
	viewer        *models.Role
	group         *models.Group
	machine       *models.MachineIdentity
	secret        *models.SecretNode
	accessReq     *models.AccessRequest
	risk          *models.RiskException
	dynCfg        *models.DynamicSecretConfig
	newRole       *models.Role
	perm          *models.Permission
	newOwner      *models.User
	project       *models.Project
	env           *models.Environment
}

func newActorGrantWorld(t *testing.T, f *ctaReview) *actorGrantWorld {
	t.Helper()
	w := &actorGrantWorld{f: f}
	w.actor = f.user("agr-actor", "project_admin")
	f.grantAt(w.actor.ID, "admin", Scope{})
	w.target = f.user("agr-target", "project_viewer")
	var err error
	w.viewer, err = f.setup.Storage().GetRoleByName(f.ctx, "project_viewer")
	require.NoError(t, err)
	w.group = &models.Group{Name: "agr-group", NameFolded: "agr-group"}
	require.NoError(t, f.setupDB.Create(w.group).Error)
	require.NoError(t, f.setup.Storage().AssignRoleToGroup(f.ctx, w.group.ID, w.viewer.ID, Scope{ProjectID: f.projectID}))
	w.machine, err = f.setup.CreateMachineIdentity(f.ctx, f.projectID, "agr-machine", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)
	w.secret = f.secret("agr-secret", w.actor.ID)
	return w
}

func (w *actorGrantWorld) count(model any, where string, args ...any) int64 {
	w.f.t.Helper()
	var n int64
	require.NoError(w.f.t, w.f.setupDB.Model(model).Where(where, args...).Count(&n).Error)
	return n
}

// prepareCustomRole creates a project-assignable custom role with no
// permissions and picks a permission (secrets.read) to add to it.
func (w *actorGrantWorld) prepareCustomRole() {
	st := w.f.setup.Storage()
	folded, err := identity.NewFoldedName("agr-custom")
	require.NoError(w.f.t, err)
	w.newRole, err = st.CreateRole(w.f.ctx, folded, "custom")
	require.NoError(w.f.t, err)
	perms, err := st.ListPermissions(w.f.ctx)
	require.NoError(w.f.t, err)
	for _, p := range perms {
		if p.Name == "secrets.read" {
			w.perm = p
		}
	}
	require.NotNil(w.f.t, w.perm, "secrets.read must be seeded")
}

// ownedByNewOwner counts the fixture secret once its owner is newOwner.
func (w *actorGrantWorld) ownedByNewOwner() int64 {
	if w.newOwner == nil {
		return 0
	}
	return w.count(&models.SecretNode{}, "id = ? AND owner_id = ?", w.secret.ID, w.newOwner.ID)
}

func (w *actorGrantWorld) rolePermCount() int64 {
	if w.newRole == nil {
		return 0
	}
	return w.count(&models.RolePermission{}, "role_id = ?", w.newRole.ID)
}

// actorGrantCases are the permitting writes that check the actor's liveness
// (requireActorActive) before their transaction. prepare runs on the setup
// connection before the race; grant is the write on replica A; landed counts
// what the grant would leave behind (zero before it ran). noPreRead marks a
// write with no liveness read of its own before the transaction (only the
// session check at the edge, outside core): there is no read to interleave
// after, so the case suspends the actor first and calls the write serially.
var actorGrantCases = []struct {
	name      string
	noPreRead bool
	prepare   func(w *actorGrantWorld)
	grant     func(w *actorGrantWorld, c *KeyorixCore) error
	landed    func(w *actorGrantWorld) int64
}{
	{
		name: "AssignUserRole",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.AssignUserRole(w.f.ctx, w.actor.ID, w.target.ID, w.viewer.ID, Scope{ProjectID: w.f.projectID, EnvironmentID: w.f.envID}, false)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.UserRole{}, "user_id = ? AND role_id = ? AND environment_id = ?", w.target.ID, w.viewer.ID, w.f.envID)
		},
	},
	{
		name: "AssignUserRoleWithExpiry",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.AssignUserRoleWithExpiry(w.f.ctx, w.actor.ID, w.target.ID, w.viewer.ID, Scope{ProjectID: w.f.projectID, EnvironmentID: w.f.envID}, time.Now().Add(time.Hour), false)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.UserRole{}, "user_id = ? AND role_id = ? AND environment_id = ?", w.target.ID, w.viewer.ID, w.f.envID)
		},
	},
	{
		name: "AssignRoleToGroup",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.AssignRoleToGroup(w.f.ctx, w.actor.ID, w.group.ID, w.viewer.ID, Scope{ProjectID: w.f.projectID, EnvironmentID: w.f.envID}, false)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.GroupRole{}, "group_id = ? AND environment_id = ?", w.group.ID, w.f.envID)
		},
	},
	{
		name: "AssignGroupRoleWithExpiry",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.AssignGroupRoleWithExpiry(w.f.ctx, w.actor.ID, w.group.ID, w.viewer.ID, Scope{ProjectID: w.f.projectID, EnvironmentID: w.f.envID}, time.Now().Add(time.Hour), false)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.GroupRole{}, "group_id = ? AND environment_id = ?", w.group.ID, w.f.envID)
		},
	},
	{
		name: "AddUserToGroupGlobal",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.AddUserToGroupGlobal(w.f.ctx, w.actor.ID, false, w.target.ID, w.group.ID)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.UserGroup{}, "user_id = ? AND group_id = ?", w.target.ID, w.group.ID)
		},
	},
	{
		name: "AssignMachineRole",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.AssignMachineRole(w.f.ctx, w.machine.ID, w.viewer.ID, Scope{ProjectID: w.f.projectID}, w.actor.ID, false)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.MachineIdentityRole{}, "machine_identity_id = ?", w.machine.ID)
		},
	},
	{
		name: "IssueMachineToken",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.IssueMachineToken(w.f.ctx, w.f.projectID, w.machine.ID, w.actor.ID, IssueMachineTokenParams{Name: "agr-token"})
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.MachineIdentityCredential{}, "machine_identity_id = ?", w.machine.ID)
		},
	},
	{
		name: "ShareSecret",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.ShareSecret(w.f.ctx, &ShareSecretRequest{SecretID: w.secret.ID, RecipientID: w.target.ID, Permission: "read", SharedBy: w.actor.ID})
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.ShareRecord{}, "secret_id = ?", w.secret.ID)
		},
	},
	{
		name:      "ShareSecretWithGroup",
		noPreRead: true,
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.ShareSecretWithGroup(w.f.ctx, &GroupShareSecretRequest{SecretID: w.secret.ID, GroupID: w.group.ID, Permission: "read", SharedBy: w.actor.ID})
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.ShareRecord{}, "secret_id = ?", w.secret.ID)
		},
	},
	{
		name: "UpdateSharePermission/widen",
		prepare: func(w *actorGrantWorld) {
			_, err := w.f.setup.ShareSecret(w.f.ctx, &ShareSecretRequest{SecretID: w.secret.ID, RecipientID: w.target.ID, Permission: "read", SharedBy: w.actor.ID})
			require.NoError(w.f.t, err)
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			var sh models.ShareRecord
			require.NoError(w.f.t, w.f.setupDB.Where("secret_id = ?", w.secret.ID).First(&sh).Error)
			_, err := c.UpdateSharePermission(w.f.ctx, &UpdateShareRequest{ShareID: sh.ID, Permission: "write", UpdatedBy: w.actor.ID})
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.ShareRecord{}, "secret_id = ? AND permission = ?", w.secret.ID, "write")
		},
	},
	{
		name: "ApproveAccessRequestWithExpiry",
		prepare: func(w *actorGrantWorld) {
			requester := w.f.user("agr-requester", "")
			var err error
			w.accessReq, err = w.f.setup.Storage().CreateAccessRequest(w.f.ctx, &models.AccessRequest{
				ProjectID: w.f.projectID, UserID: requester.ID, SuggestedRole: "project_viewer", State: AccessRequestPending,
			})
			require.NoError(w.f.t, err)
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.ApproveAccessRequestWithExpiry(w.f.ctx, w.f.projectID, w.accessReq.ID, w.actor.ID, 0, "project_viewer", time.Hour)
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			if w.accessReq == nil {
				return 0
			}
			return w.count(&models.UserRole{}, "user_id = ?", w.accessReq.UserID)
		},
	},
	{
		name:    "AssignPermissionToRole",
		prepare: func(w *actorGrantWorld) { w.prepareCustomRole() },
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.AssignPermissionToRole(w.f.ctx, w.actor.ID, w.newRole.ID, w.perm.ID, false)
		},
		landed: func(w *actorGrantWorld) int64 { return w.rolePermCount() },
	},
	{
		name:    "UpdateRole/widen",
		prepare: func(w *actorGrantWorld) { w.prepareCustomRole() },
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			ids := []uint{w.perm.ID}
			_, _, err := c.UpdateRole(w.f.ctx, w.actor.ID, &models.Role{ID: w.newRole.ID, Name: w.newRole.Name, Description: "widened"}, &ids)
			return err
		},
		landed: func(w *actorGrantWorld) int64 { return w.rolePermCount() },
	},
	{
		name: "ApproveRiskException",
		prepare: func(w *actorGrantWorld) {
			var err error
			w.risk, err = w.f.setup.CreateRiskException(w.f.ctx, w.f.adminID, false, "agr accepted gap", "other", "", "reviewed", time.Now().Add(30*24*time.Hour))
			require.NoError(w.f.t, err)
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.ApproveRiskException(w.f.ctx, w.actor.ID, false, w.risk.ID)
		},
		landed: func(w *actorGrantWorld) int64 {
			if w.risk == nil {
				return 0
			}
			return w.count(&models.RiskException{}, "id = ? AND approved = ?", w.risk.ID, true)
		},
	},
	{
		name: "CreateOIDCBinding",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.CreateOIDCBinding(w.f.ctx, w.f.projectID, w.machine.ID, "https://issuer.example.invalid", "agr-sub", w.actor.ID)
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.MachineIdentityOIDCBinding{}, "machine_identity_id = ?", w.machine.ID)
		},
	},
	{
		name: "CreateUserWithAssignments",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.CreateUserWithAssignments(w.f.ctx, &CreateUserRequest{Username: "agr-created", Email: "agr-created@example.com", DisplayName: "agr-created", Password: "UserPass123!xyz-long-enough"},
				"", []ProjectAssignment{{ProjectID: w.f.projectID, Role: "project_viewer"}}, w.actor.ID, false)
			return err
		},
		landed: func(w *actorGrantWorld) int64 { return w.count(&models.User{}, "username = ?", "agr-created") },
	},
	{
		name:    "IssueLease",
		prepare: func(w *actorGrantWorld) { w.dynCfg = dynCfg2698(w.f.t, w.f, "agr-dyn") },
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			fake := &dynamictest.FakeEngine{NativeExpiry: true}
			c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })
			_, err := c.IssueLease(w.f.ctx, w.dynCfg.ID, 60, w.actor.ID)
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			if w.dynCfg == nil {
				return 0
			}
			return w.count(&models.DynamicSecretLease{}, "config_id = ? AND status = ?", w.dynCfg.ID, "active")
		},
	},
	{
		name: "CreateUserAudited",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.CreateUserAudited(w.f.ctx, &CreateUserRequest{Username: "agr-created2", Email: "agr-created2@example.com", DisplayName: "agr-created2", Password: "UserPass123!xyz-long-enough"}, w.actor.ID, false)
			return err
		},
		landed: func(w *actorGrantWorld) int64 { return w.count(&models.User{}, "username = ?", "agr-created2") },
	},
	{
		name:      "RestoreUser",
		noPreRead: true,
		prepare: func(w *actorGrantWorld) {
			require.NoError(w.f.t, w.f.setup.DeleteUser(w.f.ctx, w.f.adminID, w.target.ID))
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.RestoreUser(w.f.ctx, w.actor.ID, w.target.ID)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.User{}, "id = ? AND deleted_at IS NULL", w.target.ID)
		},
	},
	{
		name: "ActivateBreakGlass",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			c.SetBreakGlassPolicy(BreakGlassPolicy{Enabled: true, EmergencyRole: "project_developer", DefaultTTL: time.Hour, MaxTTL: time.Hour})
			_, err := c.ActivateBreakGlass(w.f.ctx, w.f.projectID, w.actor.ID, "agr incident", "")
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.BreakGlassActivation{}, "user_id = ?", w.actor.ID)
		},
	},
	{
		name: "SetUserRoles",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.SetUserRoles(w.f.ctx, w.actor.ID, w.target.ID, []uint{w.viewer.ID}, Scope{ProjectID: w.f.projectID, EnvironmentID: w.f.envID}, false)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.UserRole{}, "user_id = ? AND role_id = ? AND environment_id = ?", w.target.ID, w.viewer.ID, w.f.envID)
		},
	},
	{
		name: "SetProjectMemberRole",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.SetProjectMemberRole(w.f.ctx, w.actor.ID, w.f.projectID, w.target.ID, "project_developer", false)
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.UserRole{}, "user_id = ? AND role_id IN (SELECT id FROM roles WHERE name = ?)", w.target.ID, "project_developer")
		},
	},
	{
		name: "RestoreGroup",
		prepare: func(w *actorGrantWorld) {
			require.NoError(w.f.t, w.f.setupDB.Delete(w.group).Error)
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.RestoreGroup(w.f.ctx, w.actor.ID, w.group.ID)
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.Group{}, "id = ?", w.group.ID) // the default scope hides a soft-deleted group
		},
	},
	{
		name:    "TransferSecretOwnership",
		prepare: func(w *actorGrantWorld) { w.newOwner = w.f.user("agr-newowner", "project_admin") },
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.TransferSecretOwnership(w.f.ctx, w.secret.ID, w.newOwner.ID, w.actor.ID, ActorTypeUser)
			return err
		},
		landed: func(w *actorGrantWorld) int64 { return w.ownedByNewOwner() },
	},
	{
		name:    "ReassignOwnedSecrets",
		prepare: func(w *actorGrantWorld) { w.newOwner = w.f.user("agr-newowner", "project_admin") },
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.ReassignOwnedSecrets(w.f.ctx, ActorTypeUser, w.actor.ID, w.f.projectID, w.actor.ID, w.newOwner.ID)
			return err
		},
		landed: func(w *actorGrantWorld) int64 { return w.ownedByNewOwner() },
	},
	{
		name: "ApproveSecretAccessRequest",
		prepare: func(w *actorGrantWorld) {
			var err error
			w.accessReq, err = w.f.setup.Storage().CreateAccessRequest(w.f.ctx, &models.AccessRequest{
				ProjectID: w.f.projectID, UserID: w.target.ID, SecretID: &w.secret.ID, State: AccessRequestPending,
			})
			require.NoError(w.f.t, err)
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			_, err := c.ApproveSecretAccessRequest(w.f.ctx, w.accessReq.ID, w.actor.ID)
			return err
		},
		landed: func(w *actorGrantWorld) int64 {
			if w.accessReq == nil {
				return 0
			}
			return w.count(&models.AccessRequest{}, "id = ? AND state = ?", w.accessReq.ID, AccessRequestApproved)
		},
	},
	{
		name: "RestoreProject",
		prepare: func(w *actorGrantWorld) {
			var err error
			w.project, err = w.f.setup.CreateProject(w.f.ctx, "agr-restore-project", "")
			require.NoError(w.f.t, err)
			require.NoError(w.f.t, w.f.setupDB.Delete(w.project).Error)
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.RestoreProject(w.f.ctx, w.actor.ID, w.project.ID)
		},
		landed: func(w *actorGrantWorld) int64 {
			if w.project == nil {
				return 0
			}
			return w.count(&models.Project{}, "id = ?", w.project.ID) // the default scope hides a soft-deleted project
		},
	},
	{
		name: "RestoreEnvironment",
		prepare: func(w *actorGrantWorld) {
			var err error
			w.env, err = w.f.setup.CreateEnvironment(w.f.ctx, w.f.projectID, "agr-restore-env")
			require.NoError(w.f.t, err)
			require.NoError(w.f.t, w.f.setupDB.Delete(w.env).Error)
		},
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.RestoreEnvironment(w.f.ctx, w.actor.ID, w.f.projectID, w.env.ID)
		},
		landed: func(w *actorGrantWorld) int64 {
			if w.env == nil {
				return 0
			}
			return w.count(&models.Environment{}, "id = ?", w.env.ID)
		},
	},
	{
		name: "GrantSecretACL",
		grant: func(w *actorGrantWorld, c *KeyorixCore) error {
			return c.GrantSecretACL(w.f.ctx, w.actor.ID, w.secret.ID, w.target.ID, []string{"secrets.read"})
		},
		landed: func(w *actorGrantWorld) int64 {
			return w.count(&models.SecretACL{}, "secret_id = ? AND user_id = ?", w.secret.ID, w.target.ID)
		},
	},
}

// TestActorGrantRace_vs_SuspendActor: each grant read the actor as active, the
// actor's suspension committed on replica B, then the grant's transaction ran
// on replica A. The grant is refused and leaves nothing behind; the suspension
// stands. Before the fix every case committed its grant.
func TestActorGrantRace_vs_SuspendActor(t *testing.T) {
	for _, be := range c12Backends {
		for _, tc := range actorGrantCases {
			t.Run(be.name+"/"+tc.name, func(t *testing.T) {
				f := be.open(t)
				w := newActorGrantWorld(t, f)
				if tc.prepare != nil {
					tc.prepare(w)
				}
				before := tc.landed(w)
				var err error
				if tc.noPreRead {
					require.NoError(t, f.coreB.SuspendUser(f.ctx, f.adminID, w.actor.ID))
					err = tc.grant(w, f.coreA)
				} else {
					coreA, arm, result := c12CoreA(t, f, w.actor.ID, func() error { return f.coreB.SuspendUser(f.ctx, f.adminID, w.actor.ID) })
					arm()
					err = tc.grant(w, coreA)
					fired, suspendErr := result()
					require.True(t, fired, "the interleaved SuspendUser must have run")
					require.NoError(t, suspendErr, "the interleaved SuspendUser must have committed")
				}

				after := tc.landed(w)
				var u models.User
				require.NoError(t, f.setupDB.First(&u, w.actor.ID).Error)
				t.Logf("grant err=%v; landed before=%d after=%d; actor state=%s", err, before, after, u.AccountState)
				require.Error(t, err, "a grant whose actor was suspended after the liveness read must be refused")
				require.ErrorIs(t, err, ErrPermissionDenied, "the refusal is requireActorActive's")
				require.Equal(t, before, after, "nothing of the refused grant may land")
				require.Equal(t, AccountSuspended, u.AccountState, "the committed suspension must stand")
			})
		}
	}
}

// TestActorGrantRace_ActiveActorStillGrants: the control. With no suspension
// the same grants, through the same hooked replica, commit: the in-transaction
// re-check refuses only an actor that is no longer active.
func TestActorGrantRace_ActiveActorStillGrants(t *testing.T) {
	for _, tc := range actorGrantCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCTAReviewSQLite(t)
			w := newActorGrantWorld(t, f)
			if tc.prepare != nil {
				tc.prepare(w)
			}
			before := tc.landed(w)
			if tc.noPreRead {
				require.NoError(t, tc.grant(w, f.coreA))
			} else {
				coreA, arm, result := c12CoreA(t, f, w.actor.ID, func() error { return nil })
				arm()
				require.NoError(t, tc.grant(w, coreA))
				fired, _ := result()
				require.True(t, fired)
			}
			require.Greater(t, tc.landed(w), before, "the grant by an active actor must land")
		})
	}
}
