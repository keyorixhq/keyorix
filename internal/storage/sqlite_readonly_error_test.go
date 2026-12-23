package storage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/stretchr/testify/require"
)

// A SQLite database in a directory the server cannot write comes back as a
// *ReadOnlyDatabaseError that names the directory and the fix (#5982). The first
// open creates the database and closes it, so no -wal/-shm sidecar is left and
// the second open needs a directory write, as the operator's chmod 555 case does.
func TestCreateLocalStorage_ReadOnlyDataDirectory(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	dir := filepath.Join(t.TempDir(), "data")
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = filepath.Join(dir, "keyorix.db")

	db, err := OpenGormDB(cfg)
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	require.NoError(t, os.Chmod(dir, 0o555))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.OpenFile(filepath.Join(dir, "probe"), os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		_ = f.Close()
		t.Skip("the directory is still writable (running as root?): the read-only case cannot be built")
	}

	_, err = NewStorageFactory().CreateStorage(cfg)
	require.Error(t, err)
	var ro *ReadOnlyDatabaseError
	require.ErrorAs(t, err, &ro, "got: %v", err)
	require.Equal(t, dir, ro.Dir)
	require.Contains(t, err.Error(), "failed to connect to database: attempt to write a readonly database")
	require.Contains(t, err.Error(), dir)
	require.Contains(t, err.Error(), "writable by the user that runs keyorix-server")
}

// A read-only database FILE in a writable directory fails in the migration step,
// not at open; it must come back as the same *ReadOnlyDatabaseError (exit 78).
func TestCreateLocalStorage_ReadOnlyDatabaseFile(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	dir := filepath.Join(t.TempDir(), "data")
	dbFile := filepath.Join(dir, "keyorix.db")
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = dbFile

	db, err := OpenGormDB(cfg)
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	require.NoError(t, os.Chmod(dbFile, 0o444))
	t.Cleanup(func() { _ = os.Chmod(dbFile, 0o600) })
	if f, err := os.OpenFile(dbFile, os.O_WRONLY, 0); err == nil {
		_ = f.Close()
		t.Skip("the database file is still writable (running as root?): the read-only case cannot be built")
	}

	_, err = NewStorageFactory().CreateStorage(cfg)
	require.Error(t, err)
	var ro *ReadOnlyDatabaseError
	require.ErrorAs(t, err, &ro, "got: %v", err)
	require.Equal(t, dir, ro.Dir)
	require.Contains(t, err.Error(), "attempt to write a readonly database")
	require.Contains(t, err.Error(), "writable by the user that runs keyorix-server")
}
