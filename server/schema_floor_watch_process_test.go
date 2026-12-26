package main

// schema_floor_watch_process_test.go — ADR-101 amendment driven against the
// real server binary: a running server whose schema epoch is now below the
// floor a newer binary recorded (the floor is raised by a second, independent
// database connection, as another replica's migration would) shuts down
// within the check interval, exits 1, and is refused on restart. A floor
// equal to its epoch does not stop it. SQLite always; PostgreSQL when
// KEYORIX_TEST_PG_DSN is set.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

const floorWatchTestInterval = time.Second

func floorWatchWriteConfig(t *testing.T, dir, storageBlock string) {
	t.Helper()
	cfg := fmt.Sprintf(`storage:
%s
    schema_floor_check_interval: %q
  encryption:
    enabled: true
    dek_path: keys/dek.key
    salt_path: keys/kek.salt
server:
  http:
    enabled: true
    port: %q
  grpc:
    enabled: false
`, storageBlock, floorWatchTestInterval.String(), freeTCPPort(t))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "keyorix.yaml"), []byte(cfg), 0o600))
}

// floorWatchJourney runs the operator-visible sequence against a migrated
// database; other is an independent connection to the same database.
func floorWatchJourney(t *testing.T, bin, dir string, other *gorm.DB) {
	epoch := appstorage.CurrentSchemaEpoch()
	setFloor := func(v int) {
		t.Helper()
		res := other.Exec("UPDATE system_metadata SET value = ?, updated_at = ? WHERE key = 'schema_min_compatible_epoch'",
			strconv.Itoa(v), time.Now().UTC())
		require.NoError(t, res.Error)
		require.EqualValues(t, 1, res.RowsAffected, "the migrated database must hold a floor row")
	}

	srv := swStartServer(t, bin, dir)
	srv.waitLog(t, fmt.Sprintf("Schema compatibility floor: re-checked every %s while running", floorWatchTestInterval), 60*time.Second)
	srv.waitLog(t, "HTTP server", 60*time.Second)
	exited := make(chan error, 1)
	go func() { exited <- srv.cmd.Wait() }()

	// Floor equal to this binary's epoch: several intervals pass, still serving.
	setFloor(epoch)
	select {
	case err := <-exited:
		t.Fatalf("server exited with the floor equal to its epoch (%v):\n%s", err, srv.output())
	case <-time.After(5 * floorWatchTestInterval):
	}

	// Floor raised above it, as a newer replica's migration records it.
	raisedAt := time.Now()
	setFloor(epoch + 1)
	select {
	case err := <-exited:
		elapsed := time.Since(raisedAt)
		var exitErr *exec.ExitError
		require.ErrorAs(t, err, &exitErr, "the server must exit with a failure status:\n%s", srv.output())
		require.Equal(t, 1, exitErr.ExitCode(), srv.output())
		t.Logf("server exited %s after the floor was raised (interval %s)", elapsed.Round(time.Millisecond), floorWatchTestInterval)
	case <-time.After(60 * time.Second):
		t.Fatalf("server kept running 60s after the floor was raised above its epoch:\n%s", srv.output())
	}
	out := srv.output()
	require.Contains(t, out, fmt.Sprintf("minimum compatible schema epoch of %d", epoch+1), out)
	require.Contains(t, out, fmt.Sprintf("above this binary's schema epoch %d", epoch), out)
	require.Contains(t, out, "Shutting down", out)
	require.NotContains(t, out, "could not re-read the schema compatibility floor", "no read failure in a healthy run")

	// The supervisor's restart is refused by the start-up check.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	again := exec.CommandContext(ctx, bin)
	again.Dir = dir
	again.Env = append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-sw", "KEYORIX_CONFIG_PATH=./keyorix.yaml")
	againOut, err := again.CombinedOutput()
	require.Error(t, err, "a restart below the floor must be refused")
	require.Contains(t, string(againOut), fmt.Sprintf("minimum compatible schema epoch of %d", epoch+1), string(againOut))
}

func floorWatchPrepare(t *testing.T, storageBlock string) (bin, dir string) {
	t.Helper()
	bin = buildServerBinary(t)
	dir = t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "keys"), 0o750))
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-sw")
	floorWatchWriteConfig(t, dir, storageBlock)
	adminEncryptionInit(t, bin, dir, env)
	out, err := runAdmin(t, bin, dir, env, "migrate", "--config", "./keyorix.yaml")
	require.NoError(t, err, out)
	return bin, dir
}

func closeGorm(t *testing.T, db *gorm.DB) {
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
}

func TestSchemaFloorWatch_SQLite_RunningServerStopsWhenFloorRises(t *testing.T) {
	bin, dir := floorWatchPrepare(t, "  type: local\n  database:\n    path: ./secrets.db")
	other, err := gorm.Open(sqlite.Open(filepath.Join(dir, "secrets.db")), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	closeGorm(t, other)
	require.NoError(t, other.Exec("PRAGMA busy_timeout = 5000").Error)
	floorWatchJourney(t, bin, dir, other)
}

func TestSchemaFloorWatch_Postgres_RunningServerStopsWhenFloorRises(t *testing.T) {
	dsn := adminPgIsolatedDatabaseDSN(t, adminPgTestDSN(t))
	bin, dir := floorWatchPrepare(t, fmt.Sprintf("  type: postgres\n  database:\n    dsn: %q", dsn))
	other, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	closeGorm(t, other)
	floorWatchJourney(t, bin, dir, other)
}
