// secret_version_generation_newest_row_test.go — the latest-version cache's
// generation is read from the newest version row alone (versionsGenerationSQL,
// PERF-READPATH-VERSIONS-1).
//
//   - TestVersionsGeneration_EveryNewestRowMutationMovesIt: every write that
//     changes the row the entry caches moves the generation, on SQLite and on
//     Postgres; a write to an older version does not, and the entry it keeps
//     serving is still exactly what a fresh read returns.
//   - TestGetLatestSecretVersion_RecreatedNewestVersionIsNotServed: the newest
//     version removed and written again under the same version_number. The old
//     (count, max, sum, sum) aggregate read the same four numbers before and
//     after, so the warm entry served the removed row's ciphertext.
//   - TestVersionsGeneration_CostIndependentOfVersionCount_Postgres: the
//     generation statement touches as many buffers for a secret with 300
//     versions as for one with a single version. The aggregate visited one heap
//     page per version (SESSION-PERF-HA-GROWTH-1: 447 buffers per read at 428
//     versions).
package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// versionGenBackends runs fn on SQLite and, when KEYORIX_TEST_PG_DSN is set,
// on Postgres (its own schema).
func versionGenBackends(t *testing.T, fn func(t *testing.T, ls *LocalStorage)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) { fn(t, newCacheTestStorage(t)) })
	t.Run("postgres", func(t *testing.T) {
		dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
		setup := pgOpen(t, dsn)
		require.NoError(t, setup.AutoMigrate(&models.SecretNode{}, &models.SecretVersion{}, &models.SecretAccessSchedule{},
			&models.ShareRecord{}, &models.SecretACL{}, &models.AccessRequest{}))
		require.NoError(t, setup.Exec("CREATE UNIQUE INDEX uniq_secret_versions_node_version ON secret_versions (secret_node_id, version_number)").Error)
		require.NoError(t, EnsureSecretNodeCacheEpoch(setup))
		fn(t, NewLocalStorage(pgOpen(t, dsn)))
	})
}

func newVersionGenSecret(t *testing.T, ls *LocalStorage) uint {
	t.Helper()
	n, err := ls.CreateSecret(context.Background(), &models.SecretNode{Name: "x", ProjectID: 1, EnvironmentID: 1, CreatedAt: time.Now(), UpdatedAt: time.Now()})
	require.NoError(t, err)
	return n.ID
}

func TestVersionsGeneration_EveryNewestRowMutationMovesIt(t *testing.T) {
	versionGenBackends(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		id := newVersionGenSecret(t, ls)
		gen := func() versionsGeneration {
			t.Helper()
			g, err := liveVersionsGeneration(ctx, ls.db, id)
			require.NoError(t, err)
			_, g2, err := readScheduleAndVersionsGeneration(ctx, ls.db, id)
			require.NoError(t, err)
			require.Equal(t, g, g2, "liveVersionsGeneration and the combined schedule statement must read the same generation")
			return g
		}
		seen := map[versionsGeneration]string{}
		moved := func(what string) versionsGeneration {
			t.Helper()
			g := gen()
			prev, dup := seen[g]
			require.False(t, dup, "%s left the generation at a value it already had after %q: a warm entry from then would be served", what, prev)
			seen[g] = what
			return g
		}

		require.Equal(t, versionsGeneration{}, moved("no version"), "no version reads as the zero generation")
		v1, err := ls.CreateSecretVersion(ctx, &models.SecretVersion{SecretNodeID: id, VersionNumber: 1, EncryptedValue: []byte("v1"), CreatedAt: time.Now()})
		require.NoError(t, err)
		moved("first version")
		v2, err := ls.CreateSecretVersion(ctx, &models.SecretVersion{SecretNodeID: id, VersionNumber: 2, EncryptedValue: []byte("v2"), CreatedAt: time.Now()})
		require.NoError(t, err)
		moved("second version")
		ok, err := ls.TryIncrementSecretReadCount(ctx, v2.ID, 5)
		require.NoError(t, err)
		require.True(t, ok)
		moved("TryIncrementSecretReadCount on the newest row")
		require.NoError(t, ls.IncrementSecretReadCount(ctx, v2.ID))
		moved("IncrementSecretReadCount on the newest row")
		// The DEK sweep's statement (internal/encryption/sweep.go), on the newest row.
		require.NoError(t, ls.db.Exec("UPDATE secret_versions SET cache_epoch = cache_epoch + 1 WHERE id = ?", v2.ID).Error)
		withV2 := moved("cache_epoch raise on the newest row")

		// An older version's write: the cached row is untouched, so the
		// generation stays, and the warm entry is still the fresh answer.
		_, err = ls.GetLatestSecretVersion(ctx, id)
		require.NoError(t, err)
		require.NoError(t, ls.IncrementSecretReadCount(ctx, v1.ID))
		require.NoError(t, ls.db.Exec("UPDATE secret_versions SET cache_epoch = cache_epoch + 1 WHERE id = ?", v1.ID).Error)
		require.Equal(t, withV2, gen(), "a write to an older version must not move the newest row's generation")
		cached, hit := ls.getCachedLatestVersion(ctx, id)
		require.True(t, hit, "the warm entry must still validate")
		var fresh models.SecretVersion
		require.NoError(t, ls.db.Where(sqlWhereSecretNodeID, id).Order("version_number DESC").First(&fresh).Error)
		require.Equal(t, fresh.ID, cached.ID)
		require.Equal(t, fresh.ReadCount, cached.ReadCount)
		require.Equal(t, fresh.EncryptedValue, cached.EncryptedValue)

		require.NoError(t, ls.db.Exec("DELETE FROM secret_versions WHERE id = ?", v2.ID).Error)
		g := gen()
		require.NotEqual(t, withV2, g, "removing the newest row must move the generation")
		require.NoError(t, ls.db.Exec("DELETE FROM secret_versions WHERE secret_node_id = ?", id).Error)
		require.Equal(t, versionsGeneration{}, gen(), "no version left reads as the zero generation again")
	})
}

func TestGetLatestSecretVersion_RecreatedNewestVersionIsNotServed(t *testing.T) {
	versionGenBackends(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		id := newVersionGenSecret(t, ls)
		_, err := ls.CreateSecretVersion(ctx, &models.SecretVersion{SecretNodeID: id, VersionNumber: 1, EncryptedValue: []byte("ONE"), CreatedAt: time.Now()})
		require.NoError(t, err)
		v2, err := ls.CreateSecretVersion(ctx, &models.SecretVersion{SecretNodeID: id, VersionNumber: 2, EncryptedValue: []byte("REMOVED"), CreatedAt: time.Now()})
		require.NoError(t, err)
		warm, err := ls.GetLatestSecretVersion(ctx, id)
		require.NoError(t, err)
		require.Equal(t, []byte("REMOVED"), warm.EncryptedValue)
		_, hit := ls.getCachedLatestVersion(ctx, id)
		require.True(t, hit, "the entry must be warm, or the assertion below proves nothing")

		require.NoError(t, ls.db.Exec("DELETE FROM secret_versions WHERE id = ?", v2.ID).Error)
		_, err = ls.CreateSecretVersion(ctx, &models.SecretVersion{SecretNodeID: id, VersionNumber: 2, EncryptedValue: []byte("WRITTEN-AGAIN"), CreatedAt: time.Now()})
		require.NoError(t, err)

		got, err := ls.GetLatestSecretVersion(ctx, id)
		require.NoError(t, err)
		require.Equal(t, []byte("WRITTEN-AGAIN"), got.EncryptedValue,
			"the warm entry served a version row that no longer exists: same count, max, read_count and cache_epoch sums, different row")
	})
}

// lastSQLLogger records the last statement gorm ran, with its binds inlined.
type lastSQLLogger struct {
	logger.Interface
	last string
}

func (l *lastSQLLogger) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	l.last, _ = fc()
}

// generationBuffers runs the statement liveVersionsGeneration issues for id
// under EXPLAIN (ANALYZE, BUFFERS) and returns the shared buffers it touched.
func generationBuffers(t *testing.T, db *gorm.DB, id uint) int {
	t.Helper()
	rec := &lastSQLLogger{Interface: logger.Discard}
	_, err := liveVersionsGeneration(context.Background(), db.Session(&gorm.Session{Logger: rec}), id)
	require.NoError(t, err)
	require.Contains(t, rec.last, "secret_versions")
	var out string
	require.NoError(t, db.Raw("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+rec.last).Row().Scan(&out))
	var plan []struct {
		Plan struct {
			Hit  int `json:"Shared Hit Blocks"`
			Read int `json:"Shared Read Blocks"`
		} `json:"Plan"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &plan), out)
	require.Len(t, plan, 1)
	return plan[0].Plan.Hit + plan[0].Plan.Read
}

func TestVersionsGeneration_CostIndependentOfVersionCount_Postgres(t *testing.T) {
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	db := pgOpen(t, dsn)
	require.NoError(t, db.AutoMigrate(&models.SecretVersion{}))
	require.NoError(t, db.Exec("CREATE UNIQUE INDEX uniq_secret_versions_node_version ON secret_versions (secret_node_id, version_number)").Error)

	// Secret 1 has one version; secret 2 gets 300, written in turn with a
	// filler secret's versions as production writes interleave over a pool, so
	// they sit on different heap pages. The ~1.5 kB value keeps about five rows
	// on a page without being moved out of line.
	const many = 300
	value := make([]byte, 1500)
	for i := range value {
		value[i] = byte(i*7919 + i/3)
	}
	ctx := context.Background()
	insert := func(node uint, ver int) {
		require.NoError(t, db.WithContext(ctx).Create(&models.SecretVersion{SecretNodeID: node, VersionNumber: ver, EncryptedValue: value, CreatedAt: time.Now()}).Error)
	}
	insert(1, 1)
	for v := 1; v <= many; v++ {
		insert(2, v)
		insert(3, v)
	}
	require.NoError(t, db.Exec("VACUUM ANALYZE secret_versions").Error)
	var pages int
	require.NoError(t, db.Raw("SELECT COUNT(DISTINCT (ctid::text::point)[0]) FROM secret_versions WHERE secret_node_id = 2").Row().Scan(&pages))
	require.Greater(t, pages, many/10, "fixture: secret 2's versions must spread over many heap pages")

	generationBuffers(t, db, 1) // warm
	generationBuffers(t, db, 2)
	one, lots := generationBuffers(t, db, 1), generationBuffers(t, db, 2)
	t.Logf("generation statement buffers: 1 version %d, %d versions on %d heap pages %d", one, many, pages, lots)
	require.LessOrEqual(t, lots, one+2,
		"the generation statement touched %d buffers for a secret with %d versions against %d for one version: its cost grows with the version count", lots, many, one)
}
