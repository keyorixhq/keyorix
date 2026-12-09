package core

// machine_identity_project_liveness_test.go — a machine identity follows its
// project's liveness. A project soft-delete suspends the identities held only
// there (INV-STORE-project-delete-suspends-machine-identities); the writers
// that make an identity usable again must not undo that under a deleted
// project: CreateMachineIdentity, MigrateUserToMachine (both modes),
// TransitionMachineIdentity to active, IssueMachineToken (plain and rotating)
// and CreateOIDCBinding each refuse with ErrProjectNotFound and write nothing
// (a refused rotation also keeps the old credential). And a re-activation in a live project takes effect at
// once: the auth-cache entries of the identity's tokens are cleared, so a
// refusal cached while it was suspended does not outlive the re-activation.
//
// SQLite always, Postgres when KEYORIX_TEST_PG_DSN is set.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func mlCredentialCount(t *testing.T, w *c4World, machineID uint) int64 {
	t.Helper()
	var n int64
	require.NoError(t, w.db.Model(&models.MachineIdentityCredential{}).Where("machine_identity_id = ?", machineID).Count(&n).Error)
	return n
}

func TestMachineIdentityProjectLiveness_CreateUnderDeletedProjectRefused(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			w := newC4World(t, backend)
			ctx := context.Background()
			p := w.project()
			require.NoError(t, w.core.storage.DeleteProject(ctx, p.ID))

			name := w.name("ml-create")
			_, err := w.core.CreateMachineIdentity(ctx, p.ID, name, MachineTypeService, "", "", 0, 0)
			require.Error(t, err, "creating a machine identity in a deleted project must fail")
			assert.True(t, errors.Is(err, storage.ErrProjectNotFound), "want ErrProjectNotFound, got %v", err)

			var n int64
			require.NoError(t, w.db.Model(&models.MachineIdentity{}).Where("name = ?", name).Count(&n).Error)
			assert.Zero(t, n, "a refused create leaves no row")
		})
	}
}

func TestMachineIdentityProjectLiveness_ActivateUnderDeletedProjectRefused(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			w := newC4World(t, backend)
			ctx := context.Background()
			admin := psRestoringAdmin(t, w)
			p := w.project()
			pm := psMint(t, w, p.ID, "ml-activate", p.ID)
			// Suspended by an admin before the delete: the cascade leaves it suspended
			// and restore would not re-activate it, so only this transition could.
			_, err := w.core.TransitionMachineIdentity(ctx, p.ID, pm.m.ID, MachineSuspended, admin.ID)
			require.NoError(t, err)
			require.NoError(t, w.core.DeleteProject(ctx, admin.ID, p.ID, true))

			_, err = w.core.TransitionMachineIdentity(ctx, p.ID, pm.m.ID, MachineActive, admin.ID)
			require.Error(t, err, "re-activating a machine identity of a deleted project must fail")
			assert.True(t, errors.Is(err, storage.ErrProjectNotFound), "want ErrProjectNotFound, got %v", err)
			assert.Equal(t, MachineSuspended, psState(t, w.db, pm.m.ID), "a refused activation leaves the identity suspended")
			_, _, _, _, err = w.core.ValidateMachineToken(ctx, pm.raw)
			assert.Error(t, err, "its token must still not authenticate")
		})
	}
}

func TestMachineIdentityProjectLiveness_MintUnderDeletedProjectRefused(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			w := newC4World(t, backend)
			ctx := context.Background()
			admin := psRestoringAdmin(t, w)
			// The minting actor passes the machine privilege ceiling (a bypass role),
			// so the only thing left to refuse the mint is the project's liveness.
			minter := w.user()
			require.NoError(t, w.db.Create(&models.UserRole{UserID: minter.ID, RoleID: w.role(true).ID}).Error)
			p, other := w.project(), w.project()
			// Home in p, a live role in other: the delete cascade keeps it ACTIVE
			// (its grants elsewhere still apply), so the state check alone does not
			// stop a mint under the deleted home project.
			pm := psMint(t, w, p.ID, "ml-mint", p.ID, other.ID)
			existing := pm.m
			require.NoError(t, w.core.DeleteProject(ctx, admin.ID, p.ID, true))
			require.Equal(t, MachineActive, psState(t, w.db, existing.ID), "fixture: the cascade keeps this identity active")
			before := mlCredentialCount(t, w, existing.ID)

			_, err := w.core.IssueMachineToken(ctx, p.ID, existing.ID, minter.ID, IssueMachineTokenParams{Name: "after-delete"})
			require.Error(t, err, "minting a token under a deleted project must fail")
			assert.True(t, errors.Is(err, storage.ErrProjectNotFound), "want ErrProjectNotFound, got %v", err)
			assert.Equal(t, before, mlCredentialCount(t, w, existing.ID), "a refused mint stores no credential")

			var cred models.MachineIdentityCredential
			require.NoError(t, w.db.Where("machine_identity_id = ?", existing.ID).First(&cred).Error)
			_, err = w.core.IssueMachineToken(ctx, p.ID, existing.ID, minter.ID, IssueMachineTokenParams{Name: "rotate-after-delete", ReplaceCredentialID: cred.ID})
			require.Error(t, err, "a rotating mint under a deleted project must not issue the new token")
			assert.True(t, errors.Is(err, storage.ErrProjectNotFound), "want ErrProjectNotFound, got %v", err)
			var live []models.MachineIdentityCredential
			require.NoError(t, w.db.Where("machine_identity_id = ? AND revoked = ?", existing.ID, false).Find(&live).Error)
			require.Len(t, live, 1, "a refused rotation issues no new credential and revokes nothing")
			assert.Equal(t, cred.ID, live[0].ID, "the credential being replaced is still the live one")
		})
	}
}

func TestMachineIdentityProjectLiveness_OIDCBindUnderDeletedProjectRefused(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			w := newC4World(t, backend)
			ctx := context.Background()
			admin := psRestoringAdmin(t, w)
			binder := w.user() // install-wide admin authority, which binding requires
			require.NoError(t, w.db.Create(&models.UserRole{UserID: binder.ID, RoleID: w.role(true).ID}).Error)
			p, other := w.project(), w.project()
			// As in the mint test: a live role elsewhere keeps it ACTIVE after the delete.
			pm := psMint(t, w, p.ID, "ml-oidc", p.ID, other.ID)
			require.NoError(t, w.core.DeleteProject(ctx, admin.ID, p.ID, true))
			require.Equal(t, MachineActive, psState(t, w.db, pm.m.ID), "fixture: the cascade keeps this identity active")

			_, err := w.core.CreateOIDCBinding(ctx, p.ID, pm.m.ID, "https://issuer.example", "repo:x", binder.ID)
			require.Error(t, err, "binding an OIDC subject under a deleted project must fail")
			assert.True(t, errors.Is(err, storage.ErrProjectNotFound), "want ErrProjectNotFound, got %v", err)
			var n int64
			require.NoError(t, w.db.Model(&models.MachineIdentityOIDCBinding{}).Where("machine_identity_id = ?", pm.m.ID).Count(&n).Error)
			assert.Zero(t, n, "a refused bind stores no binding")
		})
	}
}

func TestMachineIdentityProjectLiveness_MigrateUserUnderDeletedProjectRefused(t *testing.T) {
	for _, backend := range c4Backends(t) {
		for _, suspendSource := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/suspendSource=%v", backend, suspendSource), func(t *testing.T) {
				w := newC4World(t, backend)
				ctx := context.Background()
				actor := w.user() // outranks the source, so only liveness can refuse
				require.NoError(t, w.db.Create(&models.UserRole{UserID: actor.ID, RoleID: w.role(true).ID}).Error)
				src := w.user()
				p := w.project()
				require.NoError(t, w.core.storage.DeleteProject(ctx, p.ID))

				name := w.name("ml-migrate")
				_, err := w.core.MigrateUserToMachine(ctx, src.Username, p.ID, "", name, actor.ID, 0, suspendSource)
				require.Error(t, err, "migrating a user into a deleted project must fail")
				assert.True(t, errors.Is(err, storage.ErrProjectNotFound), "want ErrProjectNotFound, got %v", err)
				var n int64
				require.NoError(t, w.db.Model(&models.MachineIdentity{}).Where("name = ?", name).Count(&n).Error)
				assert.Zero(t, n, "a refused migration leaves no identity")
				var got models.User
				require.NoError(t, w.db.First(&got, src.ID).Error)
				assert.Equal(t, "active", got.AccountState, "a refused migration leaves the source account untouched")
			})
		}
	}
}

func TestMachineIdentityProjectLiveness_ReactivationClearsCachedTokens(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			w := newC4World(t, backend)
			ctx := context.Background()
			admin := psRestoringAdmin(t, w)
			p := w.project()
			pm := psMint(t, w, p.ID, "ml-reactivate", p.ID)
			var cleared []string
			w.core.SetTokenCacheClearer(func(h string) { cleared = append(cleared, h) })

			_, err := w.core.TransitionMachineIdentity(ctx, p.ID, pm.m.ID, MachineSuspended, admin.ID)
			require.NoError(t, err)
			_, _, _, _, err = w.core.ValidateMachineToken(ctx, pm.raw)
			require.Error(t, err, "fixture: a suspended identity's token is refused (the refusal the cache may hold)")

			cleared = nil
			_, err = w.core.TransitionMachineIdentity(ctx, p.ID, pm.m.ID, MachineActive, admin.ID)
			require.NoError(t, err, "re-activating in a live project is allowed")
			assert.True(t, slices.Contains(cleared, sha256Hex(pm.raw)),
				"re-activation must clear the token's cached auth entry so it authenticates at once; cleared=%v", cleared)
			_, _, _, _, err = w.core.ValidateMachineToken(ctx, pm.raw)
			require.NoError(t, err, "the re-activated identity's token authenticates")
		})
	}
}
