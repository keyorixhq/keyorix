// secret_metadata_cache_evict_test.go — #5924: the secret metadata cache kept a
// deleted secret's node, latest-version CIPHERTEXT and schedule resident until
// the TTL, and only an entry somebody read again was ever dropped. This file is
// the delete paths, through the public store API only: every delete path evicts
// after the delete commits, one test per path. The eviction token and the TTL
// sweep are in secret_metadata_cache_evict_unit_test.go.
package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func newEvictTestStorage(t testing.TB) *LocalStorage {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(append([]any{
		&models.Project{}, &models.Environment{}, &models.SecretNode{}, &models.SecretVersion{},
		&models.SecretAccessSchedule{}, &models.ShareRecord{}, &models.SecretACL{}, &models.AccessRequest{},
		&models.DynamicSecretConfig{}, &models.SecretDependency{},
	}, secretPurgeCascadeModels()...)...))
	require.NoError(t, EnsureSecretNodeCacheEpoch(db))
	require.NoError(t, db.Exec("CREATE UNIQUE INDEX uniq_secret_versions_node_version ON secret_versions (secret_node_id, version_number)").Error)
	return NewLocalStorage(db)
}

type evictFixture struct {
	ls      *LocalStorage
	project *models.Project
	env     *models.Environment
}

func newEvictFixture(t testing.TB) *evictFixture {
	t.Helper()
	ls := newEvictTestStorage(t)
	ctx := context.Background()
	p, err := ls.CreateProject(ctx, &models.Project{Name: "p"})
	require.NoError(t, err)
	e, err := ls.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: p.ID})
	require.NoError(t, err)
	return &evictFixture{ls: ls, project: p, env: e}
}

// cachedSecret creates a secret with a version and a schedule and reads all
// three through the store, so the cache holds its node, ciphertext and schedule.
func (f *evictFixture) cachedSecret(t *testing.T, name, status string, isSecret bool) uint {
	t.Helper()
	ctx := context.Background()
	n, err := f.ls.CreateSecret(ctx, &models.SecretNode{
		Name: name, ProjectID: f.project.ID, EnvironmentID: f.env.ID, Status: status,
		IsSecret: isSecret, Type: "text", CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})
	require.NoError(t, err)
	_, err = f.ls.CreateSecretVersion(ctx, &models.SecretVersion{
		SecretNodeID: n.ID, VersionNumber: 1, EncryptedValue: []byte("CIPHERTEXT-" + name), CreatedAt: time.Now(),
	})
	require.NoError(t, err)
	require.NoError(t, f.ls.SetSecretAccessSchedule(ctx, &models.SecretAccessSchedule{
		SecretNodeID: n.ID, AllowedDays: "1,2,3", StartHour: 1, EndHour: 2, Timezone: "UTC",
	}))
	requireRootStoreFillsAndHits(t, ctx, f.ls, n.ID, true, true, true)
	return n.ID
}

func requireCacheHolds(t testing.TB, ls *LocalStorage, id uint, want bool, msg string) {
	t.Helper()
	c := ls.secretMetaCache
	c.mu.Lock()
	defer c.mu.Unlock()
	_, node := c.nodes[id]
	_, version := c.versions[id]
	_, schedule := c.schedules[id]
	if want {
		require.True(t, node && version && schedule, "%s: node=%v version=%v schedule=%v", msg, node, version, schedule)
		return
	}
	require.False(t, node || version || schedule, "%s: node=%v version=%v schedule=%v", msg, node, version, schedule)
}

func requireCacheEmpty(t testing.TB, ls *LocalStorage, msg string) {
	t.Helper()
	c := ls.secretMetaCache
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Zero(t, len(c.nodes)+len(c.versions)+len(c.schedules),
		"%s: nodes=%d versions=%d schedules=%d", msg, len(c.nodes), len(c.versions), len(c.schedules))
}

func TestDeleteSecret_EvictsCachedNodeVersionAndSchedule(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	id := f.cachedSecret(t, "s", "active", true)

	require.NoError(t, f.ls.DeleteSecret(context.Background(), id))

	requireCacheEmpty(t, f.ls, "the cache still holds the deleted secret's ciphertext")
}

func TestDeleteSecret_FolderIsEvicted(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	id := f.cachedSecret(t, "folder", "active", false)

	require.NoError(t, f.ls.DeleteSecret(context.Background(), id))

	requireCacheEmpty(t, f.ls, "a deleted folder node is still cached")
}

func TestDeleteSecret_OtherSecretsStayCached(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	gone := f.cachedSecret(t, "gone", "active", true)
	kept := f.cachedSecret(t, "kept", "active", true)

	require.NoError(t, f.ls.DeleteSecret(context.Background(), gone))

	requireCacheHolds(t, f.ls, gone, false, "deleted secret")
	requireCacheHolds(t, f.ls, kept, true, "the eviction must be per secret, not a flush (it would hide a missed delete path)")
}

func TestDeleteSecret_FailedDeleteKeepsTheCache(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	id := f.cachedSecret(t, "s", "active", true)

	require.Error(t, f.ls.DeleteSecret(context.Background(), id+1000))

	requireCacheHolds(t, f.ls, id, true, "a delete that failed must not evict")
}

// A core delete runs through WithTransaction, whose clone's own Transaction is a
// savepoint: eviction has to wait for the OUTER commit, and a rollback must not evict.
func TestDeleteSecret_ViaWithTransactionEvictsAfterCommitOnly(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	ctx := context.Background()
	id := f.cachedSecret(t, "s", "active", true)

	sentinel := errors.New("roll back on purpose")
	err := f.ls.WithTransaction(ctx, func(tx storage.Storage) error {
		require.NoError(t, tx.DeleteSecret(ctx, id))
		requireCacheHolds(t, f.ls, id, true, "evicted before the outer transaction committed")
		return sentinel
	})
	require.ErrorIs(t, err, sentinel)
	requireCacheHolds(t, f.ls, id, true, "a ROLLED BACK delete evicted the entry")

	err = f.ls.WithTransaction(ctx, func(tx storage.Storage) error {
		return tx.WithTransaction(ctx, func(inner storage.Storage) error {
			return inner.DeleteSecret(ctx, id)
		})
	})
	require.NoError(t, err)
	requireCacheEmpty(t, f.ls, "a committed delete through WithTransaction (nested) left the entry")
}

func TestDeleteProject_EvictsEverySecretOfTheProject(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	a := f.cachedSecret(t, "a", "active", true)
	b := f.cachedSecret(t, "b", "active", true)

	require.NoError(t, f.ls.DeleteProject(context.Background(), f.project.ID))

	requireCacheHolds(t, f.ls, a, false, "secret a")
	requireCacheHolds(t, f.ls, b, false, "secret b")
	requireCacheEmpty(t, f.ls, "project delete")
}

// DeleteProjectIfEmpty only deletes a project with no live secret, so its
// cascade sweeps none and has nothing to evict by ID; what matters is that the
// refusing path evicts nothing and the deleting path still commits.
func TestDeleteProjectIfEmpty_RefusalKeepsTheCacheAndDeleteCommits(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	ctx := context.Background()
	id := f.cachedSecret(t, "s", "active", true)

	blocking, err := f.ls.DeleteProjectIfEmpty(ctx, f.project.ID)
	require.NoError(t, err)
	require.Equal(t, 1, blocking)
	requireCacheHolds(t, f.ls, id, true, "a refused project delete evicted")

	require.NoError(t, f.ls.DeleteSecret(ctx, id))
	blocking, err = f.ls.DeleteProjectIfEmpty(ctx, f.project.ID)
	require.NoError(t, err)
	require.Zero(t, blocking)
	requireCacheEmpty(t, f.ls, "project deleted after its secret")
}

func TestDeleteEnvironment_EvictsNonActiveNodesLeftInIt(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	// DeleteEnvironment refuses on ACTIVE secrets only: a suspended node stays
	// live in the environment and is orphaned by the delete.
	id := f.cachedSecret(t, "suspended", "suspended", true)

	require.NoError(t, f.ls.DeleteEnvironment(context.Background(), f.env.ID))

	requireCacheHolds(t, f.ls, id, false, "the node left in the deleted environment is still cached")
}

func TestPurgeDeletedSecretsBefore_EvictsPurgedSecrets(t *testing.T) {
	t.Parallel()
	f := newEvictFixture(t)
	ctx := context.Background()
	id := f.cachedSecret(t, "s", "active", true)
	require.NoError(t, f.ls.DeleteSecret(ctx, id))
	require.NoError(t, f.ls.db.Unscoped().Model(&models.SecretNode{}).Where("id = ?", id).
		Update("deleted_at", time.Now().AddDate(0, 0, -40)).Error)

	// A reader can still re-cache a soft-deleted secret's latest version until it
	// is purged (see the LEFTOVER in the PR); the purge must drop that entry.
	_, err := f.ls.GetLatestSecretVersion(ctx, id)
	require.NoError(t, err)
	f.ls.secretMetaCache.mu.Lock()
	_, warm := f.ls.secretMetaCache.versions[id]
	f.ls.secretMetaCache.mu.Unlock()
	require.True(t, warm, "premise: the soft-deleted secret's version is cached")

	n, err := f.ls.PurgeDeletedSecretsBefore(ctx, time.Now().AddDate(0, 0, -30))
	require.NoError(t, err)
	require.Equal(t, int64(1), n)

	requireCacheEmpty(t, f.ls, "a purged secret's ciphertext is still cached")
}
