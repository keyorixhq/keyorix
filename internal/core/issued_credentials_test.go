package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// INFOSEC-LEASE-HOLDER-1 (FABLE-INFOSEC-AUTHZ-1 D-B (a), FABLE-INFOSEC-REDTEAM-1
// D-4): the administrator who suspends, deletes or removes a principal sees the
// live leases and machine tokens it issued, and revokes them through the
// existing routes. Nothing is revoked automatically. Each case runs on SQLite
// and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.

type issuedWorld struct {
	*agentLeaseWorld
	bob *models.User
}

func newIssuedWorld(t *testing.T, c *KeyorixCore, st *store.LocalStorage) *issuedWorld {
	t.Helper()
	w := newAgentLeaseWorld(t, c, st)
	bob, err := c.CreateUser(context.Background(), &CreateUserRequest{
		Username: "bob-issuer", Email: "bob-issuer@example.com", DisplayName: "Bob", Password: "Tr1cky-Passphrase-For-Tests!",
	})
	require.NoError(t, err)
	require.NoError(t, c.AddProjectMember(context.Background(), w.adminID, w.project.ID, bob.ID, "project_admin", false))
	return &issuedWorld{agentLeaseWorld: w, bob: bob}
}

// adminView is the view the bootstrapped admin gets of principal p.
func (w *issuedWorld) adminView(t *testing.T, p IssuerPrincipal, projectID uint) *IssuedCredentials {
	t.Helper()
	v, err := w.c.ListIssuedCredentials(context.Background(), ActorTypeUser, w.adminID, p, projectID)
	require.NoError(t, err)
	return v
}

func leaseIDs(v *IssuedCredentials) []string {
	out := []string{}
	for _, l := range v.Leases {
		out = append(out, l.LeaseID)
	}
	return out
}

func tokenIDs(v *IssuedCredentials) []uint {
	out := []uint{}
	for _, m := range v.MachineTokens {
		out = append(out, m.CredentialID)
	}
	return out
}

type issuedCase struct {
	name string
	run  func(t *testing.T, w *issuedWorld)
}

var issuedCases = []issuedCase{
	{"UserLeaseListedAfterSuspend_OtherPrincipalNot_RevokeWorks", func(t *testing.T, w *issuedWorld) {
		ctx := context.Background()
		mine, err := w.c.IssueLease(ctx, w.cfg.ID, 0, w.bob.ID)
		require.NoError(t, err)
		other, err := w.c.IssueLease(ctx, w.cfg.ID, 0, w.adminID)
		require.NoError(t, err)

		require.NoError(t, w.c.SuspendUser(ctx, w.adminID, w.bob.ID))
		assert.Equal(t, "active", w.lease(t, mine.LeaseID).Status, "suspend revokes nothing by itself (no automatic revoke)")

		v := w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0)
		assert.Equal(t, []string{mine.LeaseID}, leaseIDs(v), "bob's lease is listed, the admin's is not")
		require.Len(t, v.Leases, 1)
		assert.Equal(t, w.project.ID, v.Leases[0].ProjectID)
		assert.Equal(t, "active", v.Leases[0].Status)

		require.NoError(t, w.c.RevokeLease(ctx, mine.LeaseID, w.adminID, "offboarding"))
		assert.Equal(t, "revoked", w.lease(t, mine.LeaseID).Status)
		assert.Contains(t, w.fake.Revoked, mine.Username, "the revoke reached the target")
		assert.Empty(t, w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0).Leases, "a revoked lease is no longer listed")
		assert.Equal(t, []string{other.LeaseID}, leaseIDs(w.adminView(t, IssuerPrincipal{UserID: w.adminID}, 0)))
	}},
	{"UserLeaseListedAfterDelete", func(t *testing.T, w *issuedWorld) {
		ctx := context.Background()
		mine, err := w.c.IssueLease(ctx, w.cfg.ID, 0, w.bob.ID)
		require.NoError(t, err)
		require.NoError(t, w.c.DeleteUser(ctx, w.adminID, w.bob.ID))
		assert.Equal(t, []string{mine.LeaseID}, leaseIDs(w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0)))
	}},
	{"MemberRemoval_ProjectFilter", func(t *testing.T, w *issuedWorld) {
		ctx := context.Background()
		here, err := w.c.IssueLease(ctx, w.cfg.ID, 0, w.bob.ID)
		require.NoError(t, err)
		proj2, err := w.st.CreateProject(ctx, &models.Project{Name: "issued-elsewhere"})
		require.NoError(t, err)
		env2, err := w.st.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: proj2.ID})
		require.NoError(t, err)
		cfg2, err := w.c.CreateDynamicSecretConfig(ctx, &CreateDynamicSecretConfigRequest{
			Name: "pg-ro-2", ProjectID: proj2.ID, EnvironmentID: env2.ID, BackendType: "postgres",
			AdminDSN: adminDSNPlain, CreationTemplate: "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};",
			DefaultTTLSeconds: 3600, MaxTTLSeconds: 7200, CreatedBy: "admin", ActorID: w.adminID,
		})
		require.NoError(t, err)
		elsewhere, err := w.c.IssueLease(ctx, cfg2.ID, 0, w.bob.ID)
		require.NoError(t, err)

		// bob is the project's only admin; the last-admin guard wants another first.
		require.NoError(t, w.c.AddProjectMember(ctx, w.adminID, w.project.ID, w.adminID, "project_admin", false))
		require.NoError(t, w.c.RemoveProjectMember(ctx, w.adminID, w.project.ID, w.bob.ID))
		assert.Equal(t, []string{here.LeaseID}, leaseIDs(w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, w.project.ID)),
			"the member-removal view lists only this project's leases")
		assert.ElementsMatch(t, []string{here.LeaseID, elsewhere.LeaseID}, leaseIDs(w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0)))
	}},
	{"MachineTokenIssuedByUserListed_OthersNot_RevokeWorks", func(t *testing.T, w *issuedWorld) {
		ctx := context.Background()
		svc := w.machine(t, "svc-a", MachineTypeService)
		res, err := w.c.IssueMachineToken(ctx, w.project.ID, svc.ID, w.bob.ID, IssueMachineTokenParams{Name: "bob-token"})
		require.NoError(t, err)
		stored, err := w.st.GetMachineIdentityCredentialByID(ctx, res.Credential.ID)
		require.NoError(t, err)
		require.NotNil(t, stored.IssuedByUserID, "REDTEAM D-4: the human issuer is stored")
		assert.Equal(t, w.bob.ID, *stored.IssuedByUserID)

		adminTok, err := w.c.IssueMachineToken(ctx, w.project.ID, svc.ID, w.adminID, IssueMachineTokenParams{Name: "admin-token"})
		require.NoError(t, err)
		// A token from before the column existed (no issuer) and a token bob
		// issued that has expired are not listed.
		legacy, err := w.st.CreateMachineIdentityCredential(ctx, &models.MachineIdentityCredential{
			MachineIdentityID: svc.ID, Name: "legacy", TokenHash: "legacy-hash", TokenPrefix: "kx_machine_legacy", CreatedAt: w.now,
		})
		require.NoError(t, err)
		past := w.now.Add(-time.Hour)
		_, err = w.st.CreateMachineIdentityCredential(ctx, &models.MachineIdentityCredential{
			MachineIdentityID: svc.ID, Name: "expired", TokenHash: "expired-hash", TokenPrefix: "kx_machine_expird",
			CreatedAt: w.now.Add(-2 * time.Hour), ExpiresAt: &past, IssuedByUserID: &w.bob.ID,
		})
		require.NoError(t, err)

		require.NoError(t, w.c.SuspendUser(ctx, w.adminID, w.bob.ID))
		v := w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0)
		assert.Equal(t, []uint{res.Credential.ID}, tokenIDs(v))
		require.Len(t, v.MachineTokens, 1)
		assert.Equal(t, svc.ID, v.MachineTokens[0].MachineIdentityID)
		assert.Equal(t, w.project.ID, v.MachineTokens[0].ProjectID)
		assert.Equal(t, []uint{res.Credential.ID}, tokenIDs(w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, w.project.ID)))
		assert.NotContains(t, tokenIDs(w.adminView(t, IssuerPrincipal{UserID: w.adminID}, 0)), legacy.ID, "an issuer-less token is attributed to nobody")
		assert.Equal(t, []uint{adminTok.Credential.ID}, tokenIDs(w.adminView(t, IssuerPrincipal{UserID: w.adminID}, 0)))

		_, err = w.c.RevokeMachineToken(ctx, w.project.ID, svc.ID, res.Credential.ID, w.adminID)
		require.NoError(t, err)
		assert.Empty(t, w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0).MachineTokens)
	}},
	{"MachineIssuerLeaseListedOnByIDRoute", func(t *testing.T, w *issuedWorld) {
		svc := w.machine(t, "svc-lease", MachineTypeService)
		got, err := w.c.IssueLease(machineCtx(svc), w.cfg.ID, 0, 0)
		require.NoError(t, err)
		l := w.lease(t, got.LeaseID)
		require.NotNil(t, l.IssuedByMachineIdentityID, "the by-id route records a non-agent machine issuer")
		assert.Equal(t, svc.ID, *l.IssuedByMachineIdentityID)
		assert.Nil(t, l.IssuedByUserID)

		assert.Equal(t, []string{got.LeaseID}, leaseIDs(w.adminView(t, IssuerPrincipal{MachineIdentityID: svc.ID}, w.project.ID)))
		assert.Empty(t, w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0).Leases)

		_, err = w.c.ListIssuedCredentials(context.Background(), ActorTypeUser, w.adminID, IssuerPrincipal{MachineIdentityID: svc.ID}, w.project.ID+1000)
		assert.ErrorIs(t, err, ErrMachineIdentityNotFound, "a machine outside the route's project is 404")
	}},
	{"CallerWithoutReadSeesNothing", func(t *testing.T, w *issuedWorld) {
		ctx := context.Background()
		_, err := w.c.IssueLease(ctx, w.cfg.ID, 0, w.bob.ID)
		require.NoError(t, err)
		svc := w.machine(t, "svc-b", MachineTypeService)
		_, err = w.c.IssueMachineToken(ctx, w.project.ID, svc.ID, w.bob.ID, IssueMachineTokenParams{Name: "t"})
		require.NoError(t, err)
		carol, err := w.c.CreateUser(ctx, &CreateUserRequest{
			Username: "carol-norole", Email: "carol-norole@example.com", DisplayName: "Carol", Password: "Tr1cky-Passphrase-For-Tests!",
		})
		require.NoError(t, err)
		v, err := w.c.ListIssuedCredentials(ctx, ActorTypeUser, carol.ID, IssuerPrincipal{UserID: w.bob.ID}, 0)
		require.NoError(t, err)
		assert.Empty(t, v.Leases, "no secrets.read at the lease's scope: not shown")
		assert.Empty(t, v.MachineTokens, "no users.read at the machine's project: not shown")
		// Calibration: the admin sees both.
		av := w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0)
		assert.Len(t, av.Leases, 1)
		assert.Len(t, av.MachineTokens, 1)
	}},
	{"PermissionLookupFaultFailsClosed", func(t *testing.T, w *issuedWorld) {
		_, err := w.c.IssueLease(context.Background(), w.cfg.ID, 0, w.bob.ID)
		require.NoError(t, err)
		inner := w.c.storage
		w.c.storage = faultstorage.NewFaultyStorage(inner, &faultstorage.FaultSpec{
			Method: "ResolveUserPermissionAt", NthCall: 1, Kind: faultstorage.KindError,
			Err: errors.New("injected: ResolveUserPermissionAt"),
		})
		v, err := w.c.ListIssuedCredentials(context.Background(), ActorTypeUser, w.adminID, IssuerPrincipal{UserID: w.bob.ID}, 0)
		require.Error(t, err, "a failed permission lookup refuses the view, never a short list that looks complete")
		assert.Nil(t, v)
		// Calibration: without the fault the lease is listed.
		w.c.storage = inner
		assert.Len(t, w.adminView(t, IssuerPrincipal{UserID: w.bob.ID}, 0).Leases, 1)
	}},
	{"ExactlyOnePrincipal", func(t *testing.T, w *issuedWorld) {
		_, err := w.c.ListIssuedCredentials(context.Background(), ActorTypeUser, w.adminID, IssuerPrincipal{}, 0)
		assert.ErrorIs(t, err, ErrValidation)
		_, err = w.c.ListIssuedCredentials(context.Background(), ActorTypeUser, w.adminID, IssuerPrincipal{UserID: 1, MachineIdentityID: 1}, 0)
		assert.ErrorIs(t, err, ErrValidation)
	}},
}

// TestIssuedCredentials_SQLite runs every offboarding-view case on SQLite.
func TestIssuedCredentials_SQLite(t *testing.T) {
	for _, tc := range issuedCases {
		t.Run(tc.name, func(t *testing.T) {
			c, st := newBootstrappedCore(t)
			tc.run(t, newIssuedWorld(t, c, st))
		})
	}
}

// TestIssuedCredentials_Postgres is the PostgreSQL twin. Skips without KEYORIX_TEST_PG_DSN.
func TestIssuedCredentials_Postgres(t *testing.T) {
	base := pgTestDSN(t)
	for _, tc := range issuedCases {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewLocalStorage(pgOpen(t, pgMigratedDatabaseDSN(t, base)))
			c := NewKeyorixCore(st)
			c.SetBootstrapToken("test-bootstrap-token")
			_, err := c.BootstrapSystem(context.Background(), &BootstrapRequest{
				Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!", DisplayName: "Admin",
				Token: "test-bootstrap-token",
			})
			require.NoError(t, err)
			tc.run(t, newIssuedWorld(t, c, st))
		})
	}
}
