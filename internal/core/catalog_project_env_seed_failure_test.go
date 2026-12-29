package core

// catalog_project_env_seed_failure_test.go: a project's environments are part of its create
// (FAULT-TRIAGE-1). If seeding one of them fails or panics, CreateProject/CreateProjectWithEnvs
// return an error and nothing is left behind: no project row, no environment, no
// project.created audit row. Before, the project committed without the environment and the
// caller (REST and gRPC alike) was told the create succeeded.

import (
	"context"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failEnvStorage fails (or, with panics, panics in) CreateEnvironment for exactly one named
// environment, mirroring failOnceProjectMemberStorage's re-wrap-across-WithTransaction idiom
// (project_members_atomicity_test.go) so the fault also fires on the transaction-scoped
// handle CreateProject's seeding loop actually uses.
func failEnvStorage(inner storage.Storage, failEnvName string, panics bool) storage.Storage {
	return hooked(inner, &storeHooks{
		WrapTx: true,
		CreateEnvironment: func(next storage.Storage, ctx context.Context, env *models.Environment) (*models.Environment, error) {
			if env.Name == failEnvName {
				if panics {
					panic("injected panic: CreateEnvironment " + failEnvName)
				}
				return nil, errors.New("injected fault: CreateEnvironment " + failEnvName)
			}
			return next.CreateEnvironment(ctx, env)
		},
	})
}

// createdRows counts what a create may leave behind: environments overall and the
// project.created audit rows, read from the committed database.
func createdRows(t *testing.T, base *store.LocalStorage) (envs, created int64) {
	t.Helper()
	require.NoError(t, base.DB().Model(&models.Environment{}).Count(&envs).Error)
	require.NoError(t, base.DB().Model(&models.AuditEvent{}).Where("event_type = ?", EventProjectCreated).Count(&created).Error)
	return envs, created
}

// requireNothingCreated asserts the failed create named project left no trace.
func requireNothingCreated(t *testing.T, ctx context.Context, base *store.LocalStorage, project string, envsBefore, createdBefore int64) {
	t.Helper()
	_, err := base.GetProjectByName(ctx, project)
	require.Error(t, err, "the project row must have rolled back with the failed environment")
	envs, created := createdRows(t, base)
	assert.Equal(t, envsBefore, envs, "no environment of the failed create may survive")
	assert.Equal(t, createdBefore, created, "no project.created row for a project that does not exist")
}

func TestCreateProject_EnvironmentSeedFailure_FailsTheWholeCreate(t *testing.T) {
	for _, panics := range []bool{false, true} {
		name := map[bool]string{false: "error", true: "panic"}[panics]
		t.Run(name, func(t *testing.T) {
			c, base := newBootstrappedCore(t)
			c.storage = failEnvStorage(base, "staging", panics)
			ctx := WithMutationAuditActor(context.Background(), 1)
			envsBefore, createdBefore := createdRows(t, base)

			project, err := c.CreateProject(ctx, "demo-project", "")
			require.Error(t, err, "a create that could not seed staging must not report success")
			assert.Nil(t, project)
			assert.NotContains(t, err.Error(), "injected panic", "the panic value stays in the server log")
			requireNothingCreated(t, ctx, base, "demo-project", envsBefore, createdBefore)

			// The caller recovers by retrying the same create once the fault clears.
			c.storage = base
			project, err = c.CreateProject(ctx, "demo-project", "")
			require.NoError(t, err, "the retry must not trip over a half-created project")
			envs, err := base.ListEnvironmentsByProject(ctx, project.ID)
			require.NoError(t, err)
			assert.Len(t, envs, len(defaultEnvironmentNames))
		})
	}
}

func TestCreateProjectWithEnvs_EnvironmentSeedFailure_FailsTheWholeCreate(t *testing.T) {
	for _, panics := range []bool{false, true} {
		name := map[bool]string{false: "error", true: "panic"}[panics]
		t.Run(name, func(t *testing.T) {
			c, base := newBootstrappedCore(t)
			c.storage = failEnvStorage(base, "qa", panics)
			ctx := WithMutationAuditActor(context.Background(), 1)
			envsBefore, createdBefore := createdRows(t, base)

			project, err := c.CreateProjectWithEnvs(ctx, "custom-envs-project", "", []string{"dev", "qa", "prod"})
			require.Error(t, err)
			assert.Nil(t, project)
			requireNothingCreated(t, ctx, base, "custom-envs-project", envsBefore, createdBefore)
		})
	}
}

// TestCreateProjectWithEnvs_RepeatedNameSeedsOnce: with seeding part of the create, a name
// listed twice must not fail it on the (project, name) unique index.
func TestCreateProjectWithEnvs_RepeatedNameSeedsOnce(t *testing.T) {
	c, base := newBootstrappedCore(t)
	ctx := context.Background()
	project, err := c.CreateProjectWithEnvs(ctx, "repeated-envs", "", []string{"dev", "qa", "dev"})
	require.NoError(t, err)
	envs, err := base.ListEnvironmentsByProject(ctx, project.ID)
	require.NoError(t, err)
	names := make([]string, 0, len(envs))
	for _, e := range envs {
		names = append(names, e.Name)
	}
	assert.ElementsMatch(t, []string{"dev", "qa"}, names)
}

// TestCreateProject_NoSeedFailure_AllEnvironments is the negative case: a normal create
// seeds every default environment.
func TestCreateProject_NoSeedFailure_AllEnvironments(t *testing.T) {
	c, base := newBootstrappedCore(t)
	c.storage = failEnvStorage(base, "", false)

	ctx := context.Background()
	project, err := c.CreateProject(ctx, "clean-project", "")
	require.NoError(t, err)

	envs, err := base.ListEnvironmentsByProject(ctx, project.ID)
	require.NoError(t, err)
	assert.Len(t, envs, 3, "all three default environments must have seeded")
}
