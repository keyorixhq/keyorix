package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// ADR-061 Amendment 1 §4 (PR 5): an agent leases dynamic credentials by
// reference, revokes only its own leases, gets a 900 s default and a 3600 s
// ceiling, and cannot renew. Each case runs on SQLite and, with
// KEYORIX_TEST_PG_DSN, on PostgreSQL.

const agentLeaseRef = "agent-lease/production/pg-ro"

type agentLeaseWorld struct {
	c       *KeyorixCore
	st      *store.LocalStorage
	fake    *dynamictest.FakeEngine
	now     time.Time
	project *models.Project
	env     *models.Environment
	cfg     *models.DynamicSecretConfig
	adminID uint
}

func newAgentLeaseWorld(t *testing.T, c *KeyorixCore, st *store.LocalStorage) *agentLeaseWorld {
	t.Helper()
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	fake := &dynamictest.FakeEngine{NativeExpiry: true}
	now := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.SetAuthEncryptor(enc)
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })

	proj, err := st.CreateProject(ctx, &models.Project{Name: "agent-lease"})
	require.NoError(t, err)
	env, err := st.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: proj.ID})
	require.NoError(t, err)
	cfg, err := c.CreateDynamicSecretConfig(ctx, &CreateDynamicSecretConfigRequest{
		Name: "pg-ro", ProjectID: proj.ID, EnvironmentID: env.ID, BackendType: "postgres",
		AdminDSN: adminDSNPlain, CreationTemplate: "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};",
		DefaultTTLSeconds: 3600, MaxTTLSeconds: 7200, CreatedBy: "admin", ActorID: admin.ID,
	})
	require.NoError(t, err)
	return &agentLeaseWorld{c: c, st: st, fake: fake, now: now, project: proj, env: env, cfg: cfg, adminID: admin.ID}
}

func (w *agentLeaseWorld) machine(t *testing.T, name, identityType string, roles ...string) *models.MachineIdentity {
	t.Helper()
	ctx := context.Background()
	m, err := w.c.CreateMachineIdentity(ctx, w.project.ID, name, identityType, "", "", 0, 0)
	require.NoError(t, err)
	for _, roleName := range roles {
		scope := storage.Scope{ProjectID: w.project.ID}
		if roleName == "admin" || roleName == "system_admin" {
			scope = storage.Scope{}
		}
		r, err := w.st.GetRoleByName(ctx, roleName)
		require.NoError(t, err, roleName)
		// Straight to storage: no grant-time refusal in the way (the shape of a
		// grant written before ADR-061 A1, or by a widened role).
		require.NoError(t, w.st.AssignMachineRole(ctx, m.ID, r.ID, scope), roleName)
	}
	return m
}

func (w *agentLeaseWorld) lease(t *testing.T, leaseID string) *models.DynamicSecretLease {
	t.Helper()
	l, err := w.st.GetDynamicSecretLease(context.Background(), leaseID)
	require.NoError(t, err)
	return l
}

func requireLeaseRefused(t *testing.T, err error, want error) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorIs(t, err, want)
}

type agentLeaseCase struct {
	name string
	run  func(t *testing.T, w *agentLeaseWorld)
}

var agentLeaseCases = []agentLeaseCase{
	{"DefaultTTLIs900AndIssuerIsStored", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		got, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		require.NoError(t, err)
		assert.Equal(t, w.now.Add(900*time.Second), got.ExpiresAt, "no TTL asked: the agent default, not the config's 3600 s")
		l := w.lease(t, got.LeaseID)
		require.NotNil(t, l.IssuedByMachineIdentityID)
		assert.Equal(t, agent.ID, *l.IssuedByMachineIdentityID)
		assert.Nil(t, l.IssuedByUserID)
		assert.Equal(t, w.cfg.ID, l.ConfigID, "the ref resolved to the named config")
	}},
	{"TTLAbove3600IsClamped", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		got, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 7200, 0)
		require.NoError(t, err)
		assert.Equal(t, w.now.Add(time.Hour), got.ExpiresAt, "7200 s asked, config allows 7200 s: the agent ceiling wins")
		short, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 120, 0)
		require.NoError(t, err)
		assert.Equal(t, w.now.Add(2*time.Minute), short.ExpiresAt, "a request under the ceiling is kept")
		// Calibration: a human with secrets.write on the same config gets the 7200 s.
		human, err := w.c.IssueLeaseByRef(context.Background(), agentLeaseRef, 7200, w.adminID)
		require.NoError(t, err)
		assert.Equal(t, w.now.Add(2*time.Hour), human.ExpiresAt)
		l := w.lease(t, human.LeaseID)
		require.NotNil(t, l.IssuedByUserID)
		assert.Equal(t, w.adminID, *l.IssuedByUserID)
		assert.Nil(t, l.IssuedByMachineIdentityID)
	}},
	{"RevokeOwn", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		got, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		require.NoError(t, err)
		require.NoError(t, w.c.RevokeOwnLease(machineCtx(agent), got.LeaseID, 0))
		assert.Equal(t, "revoked", w.lease(t, got.LeaseID).Status)
		assert.Contains(t, w.fake.Revoked, got.Username)
	}},
	{"OtherIdentityLeaseRefused", func(t *testing.T, w *agentLeaseWorld) {
		a := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		b := w.machine(t, "agent-b", MachineTypeAgent, "project_agent")
		aLease, err := w.c.IssueLeaseByRef(machineCtx(a), agentLeaseRef, 0, 0)
		require.NoError(t, err)
		humanLease, err := w.c.IssueLease(context.Background(), w.cfg.ID, 0, w.adminID)
		require.NoError(t, err)
		for name, id := range map[string]string{"another agent's": aLease.LeaseID, "a user's": humanLease.LeaseID, "an unknown": "no-such-lease"} {
			err := w.c.RevokeOwnLease(machineCtx(b), id, 0)
			requireLeaseRefused(t, err, ErrLeaseNotOwn)
			assert.ErrorIs(t, err, ErrPermissionDenied, "%s lease", name)
		}
		// The machine id must match, not a user id equal to it.
		err = w.c.RevokeOwnLease(context.Background(), aLease.LeaseID, a.ID)
		requireLeaseRefused(t, err, ErrLeaseNotOwn)
		assert.Equal(t, "active", w.lease(t, aLease.LeaseID).Status)
		assert.Equal(t, "active", w.lease(t, humanLease.LeaseID).Status)
		assert.Empty(t, w.fake.Revoked, "nothing reached the target")
	}},
	{"AgentAdminCannotRevokeOthersOnAnyRoute", func(t *testing.T, w *agentLeaseWorld) {
		// project_admin carries secrets.write, which passes the route gate of the
		// plain revoke and revoke-all routes; for an agent it still revokes only
		// its own leases.
		agent := w.machine(t, "agent-admin", MachineTypeAgent, "project_agent", "project_admin")
		humanLease, err := w.c.IssueLease(context.Background(), w.cfg.ID, 0, w.adminID)
		require.NoError(t, err)
		requireLeaseRefused(t, w.c.RevokeLease(machineCtx(agent), humanLease.LeaseID, 0, "manual"), ErrLeaseNotOwn)
		_, _, err = w.c.RevokeLeasesForConfig(machineCtx(agent), w.cfg.ID, 0, "bulk")
		requireLeaseRefused(t, err, ErrLeaseNotOwn)
		assert.Equal(t, "active", w.lease(t, humanLease.LeaseID).Status)
		assert.Empty(t, w.fake.Revoked)
		// Its own lease it may revoke on the plain route too.
		own, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		require.NoError(t, err)
		require.NoError(t, w.c.RevokeLease(machineCtx(agent), own.LeaseID, 0, "manual"))
		// Calibration: a service identity with the same roles revokes any lease.
		svc := w.machine(t, "svc-admin", MachineTypeService, "project_admin")
		require.NoError(t, w.c.RevokeLease(machineCtx(svc), humanLease.LeaseID, 0, "manual"))
	}},
	{"LegacyLeaseWithoutIssuerIsNobodys", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		got, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		require.NoError(t, err)
		// A lease written before the columns existed (or by an epoch-15 replica).
		require.NoError(t, w.st.DB().Model(&models.DynamicSecretLease{}).Where("lease_id = ?", got.LeaseID).
			Update("issued_by_machine_identity_id", nil).Error)
		requireLeaseRefused(t, w.c.RevokeOwnLease(machineCtx(agent), got.LeaseID, 0), ErrLeaseNotOwn)
	}},
	{"NonAgentTokenWithMcpClaimRefused", func(t *testing.T, w *agentLeaseWorld) {
		svc := w.machine(t, "svc", MachineTypeService, "project_agent")
		_, err := w.c.IssueLeaseByRef(WithKeyorixClient(machineCtx(svc), "keyorix-mcp/1.0"), agentLeaseRef, 0, 0)
		requireLeaseRefused(t, err, ErrMcpRequiresAgentIdentity)
		_, err = w.c.IssueLeaseByRef(WithKeyorixClient(context.Background(), "keyorix-mcp/1.0"), agentLeaseRef, 0, w.adminID)
		requireLeaseRefused(t, err, ErrMcpRequiresAgentIdentity)
		assert.Empty(t, w.fake.Issued)
		// Calibration: the same service identity without the claim keeps its
		// dynamic_secrets.lease authority.
		_, err = w.c.IssueLeaseByRef(machineCtx(svc), agentLeaseRef, 0, 0)
		require.NoError(t, err)
	}},
	{"AdminRoleWithoutPermissionRefused", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-admin", MachineTypeAgent, "project_admin", "admin", "system_admin", "project_agent_static_values")
		_, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		requireLeaseRefused(t, err, ErrPermissionDenied)
		assert.Empty(t, w.fake.Issued, "no credential minted")
		// Calibration: the same admin roles on a service identity do lease (secrets.write).
		svc := w.machine(t, "svc-admin", MachineTypeService, "project_admin")
		_, err = w.c.IssueLeaseByRef(machineCtx(svc), agentLeaseRef, 0, 0)
		require.NoError(t, err)
	}},
	{"NoGrantAndNoPermissionRefused", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-bare", MachineTypeAgent)
		_, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		requireLeaseRefused(t, err, ErrPermissionDenied)
		svc := w.machine(t, "svc-bare", MachineTypeService)
		_, err = w.c.IssueLeaseByRef(machineCtx(svc), agentLeaseRef, 0, 0)
		requireLeaseRefused(t, err, ErrPermissionDenied)
		assert.Empty(t, w.fake.Issued)
	}},
	{"NoRenew", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		got, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		require.NoError(t, err)
		_, err = w.c.RenewLease(machineCtx(agent), got.LeaseID, 900, 0)
		requireLeaseRefused(t, err, ErrAgentLeaseRenewRefused)
		assert.Empty(t, w.fake.Renewed)
		assert.True(t, got.ExpiresAt.Equal(w.lease(t, got.LeaseID).ExpiresAt), "the same instant; Postgres returns it in the local zone")
	}},
	{"UnknownScopeAnswersAsDenial", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		ctx := machineCtx(agent)
		for _, ref := range []string{"no-such-project/production/pg-ro", "agent-lease/no-such-env/pg-ro"} {
			_, err := w.c.IssueLeaseByRef(ctx, ref, 0, 0)
			requireLeaseRefused(t, err, ErrPermissionDenied)
			assert.NotErrorIs(t, err, ErrDynamicSecretNotFound, "%s: existence is not disclosed", ref)
		}
		_, err := w.c.IssueLeaseByRef(ctx, "agent-lease/production/no-such-config", 0, 0)
		requireLeaseRefused(t, err, ErrDynamicSecretNotFound)
		_, err = w.c.IssueLeaseByRef(ctx, "not-a-ref", 0, 0)
		requireLeaseRefused(t, err, ErrValidation)
		// A caller with no authority gets the denial for a config that is not
		// there too: the name is looked up only after the scope check.
		bare := w.machine(t, "agent-bare", MachineTypeAgent)
		_, err = w.c.IssueLeaseByRef(machineCtx(bare), "agent-lease/production/no-such-config", 0, 0)
		requireLeaseRefused(t, err, ErrPermissionDenied)
	}},
	{"LookupErrorFailsClosed", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		w.c.storage = faultstorage.NewFaultyStorage(w.c.storage, &faultstorage.FaultSpec{
			Method: "ResolveMachinePermissionAt", NthCall: 1, Kind: faultstorage.KindError,
			Err: errors.New("injected: ResolveMachinePermissionAt"),
		})
		_, err := w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		require.Error(t, err)
		assert.Empty(t, w.fake.Issued, "a failed permission lookup never mints")
		// Calibration: the next call (no fault) issues.
		_, err = w.c.IssueLeaseByRef(machineCtx(agent), agentLeaseRef, 0, 0)
		require.NoError(t, err)
	}},
	{"MachineWithoutIdentityTypeRefused", func(t *testing.T, w *agentLeaseWorld) {
		agent := w.machine(t, "agent-a", MachineTypeAgent, "project_agent")
		ctx := WithMachineActor(WithActorType(context.Background(), ActorTypeMachine), agent.ID)
		_, err := w.c.IssueLeaseByRef(ctx, agentLeaseRef, 0, 0)
		requireLeaseRefused(t, err, errMachineIdentityTypeMissing)
		assert.Empty(t, w.fake.Issued)
	}},
}

// TestAgentLease_SQLite runs every agent-lease case on SQLite.
func TestAgentLease_SQLite(t *testing.T) {
	for _, tc := range agentLeaseCases {
		t.Run(tc.name, func(t *testing.T) {
			c, st := newBootstrappedCore(t)
			tc.run(t, newAgentLeaseWorld(t, c, st))
		})
	}
}

// TestAgentLease_Postgres is the PostgreSQL twin. Skips without KEYORIX_TEST_PG_DSN.
func TestAgentLease_Postgres(t *testing.T) {
	base := pgTestDSN(t)
	for _, tc := range agentLeaseCases {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewLocalStorage(pgOpen(t, pgMigratedDatabaseDSN(t, base)))
			c := NewKeyorixCore(st)
			c.SetBootstrapToken("test-bootstrap-token")
			_, err := c.BootstrapSystem(context.Background(), &BootstrapRequest{
				Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!", DisplayName: "Admin",
				Token: "test-bootstrap-token",
			})
			require.NoError(t, err)
			tc.run(t, newAgentLeaseWorld(t, c, st))
		})
	}
}
