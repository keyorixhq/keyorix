// validate_integrity_test.go -- DB-INTEGRITY-1 item 1: the integrity check of
// `admin validate` never writes the database file, runs next to a live server
// with --integrity-only, and says NOT CHECKED (never OK) where there is no
// SQLite file to check. The damage cases are in validate_integrity_damage_test.go.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/serverguard"
)

func runValidateIntegrityOnlyForTest(t *testing.T) (string, error) {
	t.Helper()
	validateIntegrityOnly = true
	defer func() { validateIntegrityOnly = false }()
	return runValidateForTest(t)
}

func fileHash(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return sha256.Sum256(b)
}

// The main database file is byte-identical after the check, healthy or
// damaged, with and without --integrity-only.
func TestValidateIntegrity_WritesNothing(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		for _, only := range []bool{false, true} {
			t.Run(map[bool]string{false: "healthy", true: "damaged"}[damaged]+map[bool]string{false: "", true: " integrity-only"}[only], func(t *testing.T) {
				cfg := seedIntegrityDatabase(t)
				if damaged {
					integrityDamageCases()[0].damage(t, cfg.Storage.Database.Path)
				}
				before := fileHash(t, cfg.Storage.Database.Path)
				if only {
					_, _ = runValidateIntegrityOnlyForTest(t)
				} else {
					_, _ = runValidateForTest(t)
				}
				require.Equal(t, before, fileHash(t, cfg.Storage.Database.Path), "the database file changed")
			})
		}
	}
}

// --integrity-only runs while a server holds the database: the server's
// presence lock is held, a writer has uncheckpointed rows in the WAL, and the
// check still reads the database (including the WAL rows) and passes. It never
// asks for the exclusive admin lock: the lock seam refuses every request here,
// and plain validate, which does ask, fails on that refusal.
func TestValidateIntegrityOnly_RunsNextToALiveServer(t *testing.T) {
	cfg := seedIntegrityDatabase(t)
	presence, err := serverguard.AcquirePresence(cfg)
	require.NoError(t, err, "premise: the server's presence lock")
	defer presence.Release() //nolint:errcheck
	old := acquireExclusive
	t.Cleanup(func() { acquireExclusive = old })
	acquireExclusive = func(*config.Config) (*serverguard.Exclusive, error) {
		return nil, errors.New("held by a live server (test)")
	}

	writer, err := sql.Open("sqlite", "file:"+cfg.Storage.Database.Path+"?_pragma=journal_mode(WAL)")
	require.NoError(t, err)
	defer writer.Close() //nolint:errcheck
	_, err = writer.Exec("PRAGMA wal_autocheckpoint=0")
	require.NoError(t, err)
	_, err = writer.Exec("INSERT INTO tags(name) VALUES ('written-while-checking')")
	require.NoError(t, err)
	wal, err := os.Stat(cfg.Storage.Database.Path + "-wal")
	require.NoError(t, err)
	require.Positive(t, wal.Size(), "premise: rows are in the WAL")

	out, err := runValidateIntegrityOnlyForTest(t)
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, integrityOKLine)

	_, err = runValidateForTest(t)
	require.ErrorContains(t, err, "held by a live server (test)", "premise: plain validate still takes the exclusive lock")
}

// A database that does not exist yet, an in-memory one and PostgreSQL are NOT
// CHECKED, never OK, and the missing file is not created.
func TestValidateIntegrity_NotCheckedWithoutASQLiteFile(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "")
		out, err := runValidateIntegrityOnlyForTest(t)
		require.NoError(t, err)
		require.Contains(t, out, integrityNotCheckedLine)
		require.NotContains(t, out, integrityOKLine)
		_, statErr := os.Stat(cfg.Storage.Database.Path)
		require.True(t, os.IsNotExist(statErr), "the check created the database file")
	})
	for _, c := range []struct{ name, typ, path string }{
		{"in-memory", "local", ":memory:"},
		{"postgres", "postgres", ""},
		{"remote", "remote", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Storage.Type = c.typ
			cfg.Storage.Database.Path = c.path
			report, err := databaseIntegrityCheck(t.Context(), cfg)
			require.NoError(t, err)
			require.Contains(t, report, integrityNotCheckedLine)
		})
	}
}

// A file that is not a database at all is a failure, not NOT CHECKED.
func TestValidateIntegrity_NotADatabaseFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.db")
	garbage := []byte("this is not an SQLite database file, just bytes......")
	require.NoError(t, os.WriteFile(path, append(garbage, make([]byte, 8192)...), 0o600))
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = path
	report, err := databaseIntegrityCheck(t.Context(), cfg)
	require.ErrorIs(t, err, errIntegrityFailed, "report:\n%s", report)
	require.Contains(t, report, integrityFailedLine)
}

// An error that stops the check before it has a verdict is not "NOT CHECKED
// with exit 0": only the deliberate not-applicable cases (remote, postgres,
// in-memory, no file yet) pass silently. A database path that is a directory
// fails the read, so it must be an error.
func TestValidateIntegrity_ReadErrorIsNotSilent(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = t.TempDir() // a directory: reading it fails with EISDIR
	report, err := databaseIntegrityCheck(t.Context(), cfg)
	require.ErrorIs(t, err, errIntegrityNotCompleted, "report:\n%s", report)
	require.Contains(t, report, integrityNotCheckedLine)
	require.NotContains(t, report, "All validations passed")

	out, err := captureStdout(t, func() error { return runAdminValidateIntegrityOnly(cfg) })
	require.ErrorIs(t, err, errIntegrityNotCompleted, "output:\n%s", out)
	require.Contains(t, out, integrityNotCheckedLine)
}

// A cancelled context (Ctrl-C during --integrity-only) is a non-zero exit.
func TestValidateIntegrity_CancelledIsNotSilent(t *testing.T) {
	cfg := seedIntegrityDatabase(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report, err := databaseIntegrityCheck(ctx, cfg)
	require.Error(t, err, "report:\n%s", report)
	require.ErrorIs(t, err, context.Canceled)
}
