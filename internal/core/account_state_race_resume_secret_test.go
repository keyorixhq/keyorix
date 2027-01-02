package core

// ACCOUNT-STATE-TAILS-2 item 2 (N3 from REVIEW-6341-DEEP-3..5): lifting a
// secret's suspension restores value reads for every principal that holds a
// grant on it. That is reinstatement, the same shape as RestoreEnvironment and
// RestoreProject, which ADR-139 fences as grant-shaped. ResumeSecret had no
// in-transaction re-check of its actor, and ResumeProjectSecrets, which resumes
// through it, was classified no-grant. So a suspension that committed after the
// request's checks did not stop it: the suspended admin's resume still
// committed, and the bulk resume reported its count with no error. ResumeSecret
// now runs actorActiveFence last in its transaction's fence chain, and
// ResumeProjectSecrets stops at the first refusal and returns it.
//
// Each test forces the interleaving over two independent connection pools into
// one database (SQLite shared file, and PostgreSQL when KEYORIX_TEST_PG_DSN is
// set): replica A's request passes its checks, replica B's SuspendUser(actor)
// commits just before A's first transaction, then A writes.

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

// resumeRaceCoreA is a core over replica A that runs concurrent (replica B's
// operation) to completion once, just before A's first transaction begins.
func resumeRaceCoreA(t *testing.T, f *ctaReview, concurrent func() error) (c *KeyorixCore, result func() (fired bool, err error)) {
	t.Helper()
	var (
		once  sync.Once
		fired bool
		bErr  error
	)
	c = NewKeyorixCore(hooked(localstore.NewLocalStorage(f.dbA), &storeHooks{
		WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
			once.Do(func() { fired = true; bErr = concurrent() })
			return next.WithTransaction(ctx, fn)
		},
	}))
	c.SetAuthEncryptor(f.enc)
	return c, func() (bool, error) { return fired, bErr }
}

// resumeRaceWorld seeds an actor who may resume secrets in the fixture project
// (project_admin there, admin install-wide, as actorGrantWorld) and n suspended
// secrets.
func resumeRaceWorld(t *testing.T, f *ctaReview, n int) (actor *models.User, secrets []*models.SecretNode) {
	t.Helper()
	actor = f.user("rsr-actor", "project_admin")
	f.grantAt(actor.ID, "admin", Scope{})
	for i := range n {
		secrets = append(secrets, f.suspendedFixtureSecret("rsr-secret-"+string(rune('a'+i))))
	}
	return actor, secrets
}

func (f *ctaReview) secretStatus(id uint) string {
	f.t.Helper()
	var status string
	require.NoError(f.t, f.setupDB.Model(&models.SecretNode{}).Where("id = ?", id).Pluck("status", &status).Error)
	return status
}

func (f *ctaReview) resumedRows(secretID uint) int64 {
	f.t.Helper()
	var n int64
	require.NoError(f.t, f.setupDB.Model(&models.AuditEvent{}).
		Where("event_type = ? AND secret_node_id = ?", EventSecretResumed, secretID).Count(&n).Error)
	return n
}

// TestResumeSecretRace_vs_SuspendActor: a suspension of the actor that commits
// between ResumeSecret's checks and its transaction refuses the resume; the
// secret stays suspended and no secret.resumed row is written.
func TestResumeSecretRace_vs_SuspendActor(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			actor, secrets := resumeRaceWorld(t, f, 1)
			s := secrets[0]
			c, result := resumeRaceCoreA(t, f, func() error { return f.coreB.SuspendUser(f.ctx, f.adminID, actor.ID) })

			_, err := c.ResumeSecret(f.ctx, s.ID, actor.ID)
			fired, bErr := result()
			require.True(t, fired, "replica A never opened its transaction: the interleaving under test never happened")
			require.NoError(t, bErr, "the suspension must commit")
			require.Error(t, err, "a resume by an actor suspended before its transaction must be refused")
			require.True(t, errors.Is(err, errActingAccountInactive), "the refusal must be the ADR-139 actor refusal, got %v", err)
			require.Equal(t, SecretStatusSuspended, f.secretStatus(s.ID), "the secret must stay suspended")
			require.Zero(t, f.resumedRows(s.ID), "no secret.resumed row for a refused resume")
		})
	}
}

// TestResumeProjectSecretsRace_vs_SuspendActor: the bulk resume stops at the
// first refusal and returns it, instead of reporting how many it resumed with
// no error; nothing is resumed.
func TestResumeProjectSecretsRace_vs_SuspendActor(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			actor, secrets := resumeRaceWorld(t, f, 2)
			c, result := resumeRaceCoreA(t, f, func() error { return f.coreB.SuspendUser(f.ctx, f.adminID, actor.ID) })

			n, err := c.ResumeProjectSecrets(f.ctx, f.projectID, actor.ID)
			fired, bErr := result()
			require.True(t, fired, "replica A never opened a transaction: the interleaving under test never happened")
			require.NoError(t, bErr, "the suspension must commit")
			require.Zero(t, n, "nothing may be resumed by a suspended actor")
			require.Error(t, err, "the refusal must be returned, not reported as a count")
			require.True(t, errors.Is(err, errActingAccountInactive), "the refusal must be the ADR-139 actor refusal, got %v", err)
			for _, s := range secrets {
				require.Equal(t, SecretStatusSuspended, f.secretStatus(s.ID), "secret %d must stay suspended", s.ID)
				require.Zero(t, f.resumedRows(s.ID))
			}
		})
	}
}

// TestResumeSecretRace_ActiveActorStillResumes: the control. With the
// concurrent write a no-op, both resumes still land.
func TestResumeSecretRace_ActiveActorStillResumes(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			actor, secrets := resumeRaceWorld(t, f, 2)
			c, _ := resumeRaceCoreA(t, f, func() error { return nil })

			_, err := c.ResumeSecret(f.ctx, secrets[0].ID, actor.ID)
			require.NoError(t, err)
			require.Equal(t, SecretStatusActive, f.secretStatus(secrets[0].ID))
			require.EqualValues(t, 1, f.resumedRows(secrets[0].ID))

			n, err := c.ResumeProjectSecrets(f.ctx, f.projectID, actor.ID)
			require.NoError(t, err)
			require.Equal(t, 1, n)
			require.Equal(t, SecretStatusActive, f.secretStatus(secrets[1].ID))
		})
	}
}
