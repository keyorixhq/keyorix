// factory_sqlite_fdatasync_default_test.go — the storage.database.fdatasync
// default (on) and "explicit false wins", through the driver seam, so they run
// on every platform. Kept apart from factory_sqlite_fdatasync_test.go so this
// file compiles against the tree before the default changed (red/green proof:
// these tests fail there). The switch is process-wide: no t.Parallel.
package storage

import (
	"bytes"
	"log"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
	msqlite "modernc.org/sqlite"
)

// recordFdatasyncSeam replaces the driver switch with a recorder that passes
// each call through to the real switch, and returns the recorded arguments.
func recordFdatasyncSeam(t *testing.T) *[]bool {
	t.Helper()
	calls := &[]bool{}
	prev := sqliteFdatasync
	sqliteFdatasync = func(on bool) (bool, error) {
		*calls = append(*calls, on)
		return prev(on)
	}
	t.Cleanup(func() { sqliteFdatasync = prev })
	return calls
}

// localConfigFromYAML builds the config the way the loader parses the file, so
// an absent key and an explicit false are exactly what an operator writes.
func localConfigFromYAML(t *testing.T, databaseYAML string) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	require.NoError(t, yaml.Unmarshal([]byte("storage:\n  type: local\n  database:\n"+databaseYAML), cfg))
	cfg.Storage.Database.Path = filepath.Join(t.TempDir(), "secrets.db")
	return cfg
}

func bootLocal(t *testing.T, cfg *config.Config) {
	t.Helper()
	st, err := NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err)
	require.NotNil(t, st)
}

func captureFdatasyncLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

const unavailableWarning = "database.fdatasync is set but this platform cannot sync with fdatasync"

// TestCreateLocalStorage_Fdatasync_OnByDefault: a config without the key asks
// the driver for fdatasync, and where the driver supports it the process ends
// up on fdatasync. Silent on every platform: the default is nobody's choice.
func TestCreateLocalStorage_Fdatasync_OnByDefault(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	restoreFdatasync(t)
	_, _ = msqlite.Fdatasync(false)
	calls := recordFdatasyncSeam(t)
	buf := captureFdatasyncLog(t)

	bootLocal(t, localConfigFromYAML(t, "    path: x\n"))

	assert.Equal(t, []bool{true}, *calls, "database.fdatasync absent must request fdatasync exactly once")
	assert.Equal(t, fdatasyncSupported(), msqlite.FdatasyncEnabled(),
		"database.fdatasync absent must leave SQLite on fdatasync where the driver supports it (%s)", runtime.GOOS)
	assert.NotContains(t, buf.String(), "fdatasync", "the default must not log anything about fdatasync")
}

// TestCreateLocalStorage_Fdatasync_ExplicitFalseWins: an explicit false keeps
// fsync even when an earlier storage in the same process switched to fdatasync
// (the switch is process-wide).
func TestCreateLocalStorage_Fdatasync_ExplicitFalseWins(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	restoreFdatasync(t)
	_, _ = msqlite.Fdatasync(true) // an earlier switch in this process (ignored where unavailable)
	calls := recordFdatasyncSeam(t)

	bootLocal(t, localConfigFromYAML(t, "    fdatasync: false\n"))

	assert.Equal(t, []bool{false}, *calls, "database.fdatasync: false must switch the process to fsync")
	assert.False(t, msqlite.FdatasyncEnabled(), "database.fdatasync: false must leave SQLite on fsync")
}

// TestOpenGormDB_Fdatasync_SameDefault: the admin commands' raw *gorm.DB path
// gets the same effective value as the server's storage.
func TestOpenGormDB_Fdatasync_SameDefault(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       []bool
	}{
		{"default", "    path: x\n", []bool{true}},
		{"explicit_false", "    fdatasync: false\n", []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restoreFdatasync(t)
			calls := recordFdatasyncSeam(t)
			db, err := OpenGormDB(localConfigFromYAML(t, tc.yaml))
			require.NoError(t, err)
			if sqlDB, dbErr := db.DB(); dbErr == nil {
				_ = sqlDB.Close()
			}
			assert.Equal(t, tc.want, *calls)
		})
	}
}
