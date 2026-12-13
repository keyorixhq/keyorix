// restore_refusal_audit_test.go: a restore refused after its archive was
// opened appends admin.restore_refused with its reason class to the target's
// audit chain (#5332). Where the target has no audit chain, or the write
// fails, the refusal is one stderr line and no database is created.
// Fixtures: restore_refusal_helpers_test.go.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.
package admin

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
)

// Each refusal class on a SQLite target with an audit chain: refused, and
// recorded with that class.
func TestAdminRestore_SQLite_Refused_WritesRefusalEvent(t *testing.T) {
	refusalTestSetup(t)
	good := refusalSQLiteArchive(t, "")
	cases := []struct {
		name, class, wantErr string
		archive              []byte
		prepare              func(t *testing.T, cfg *config.Config)
	}{
		{name: "signature", class: "signature", wantErr: "manifest signature is invalid",
			archive: i6TamperManifestCreatedAt(t, good)},
		{name: "tar-slip", class: "archive-unreadable", wantErr: "extract backup archive",
			archive: repackArchive(t, good, nil, map[string][]byte{"../escape": []byte("x")})},
		{name: "preflight schema epoch", class: "preflight", wantErr: "schema epoch",
			archive: repackArchive(t, good, editManifestField(t, "schema_epoch", 1<<30), nil)},
		{name: "relabelled v1", class: "format-version", wantErr: "retired v1 format",
			archive: repackArchive(t, good, editManifestField(t, "format_version", 1), nil)},
		{name: "wrong passphrase", class: "key-unwrap", archive: good,
			prepare: func(t *testing.T, _ *config.Config) { t.Setenv("KEYORIX_MASTER_PASSWORD", "not-the-passphrase-9999") }},
		{name: "rollback", class: "rollback-protection", wantErr: "rollback", archive: good,
			prepare: func(t *testing.T, cfg *config.Config) {
				// More substantive audit events than the archive holds.
				for range 40 {
					require.NoError(t, writeAdminAuditEvent(cfg, "test.access_revoked", "revoked", true))
				}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, dbPath := refusalSQLiteTarget(t, true)
			if tc.prepare != nil {
				tc.prepare(t, cfg)
			}
			out, stderr, err := runRefusalRestore(t, tc.archive)
			require.Error(t, err, "output was:\n%s", out)
			require.Contains(t, err.Error(), tc.wantErr)
			require.NotContains(t, stderr, "not recorded in the audit chain")
			withProbeDB(t, dbPath, func(db *gorm.DB) { requireOneRefusalRow(t, refusalRows(t, db), tc.class, err) })
		})
	}
}

// A fresh target (no database): the refusal is the stderr line, and no
// database file is created to hold it.
func TestAdminRestore_SQLite_RefusedOnFreshTarget_LogLineNoDatabase(t *testing.T) {
	refusalTestSetup(t)
	archive := i6TamperManifestCreatedAt(t, refusalSQLiteArchive(t, ""))
	_, dbPath := refusalSQLiteTarget(t, false)
	out, stderr, err := runRefusalRestore(t, archive)
	require.ErrorContains(t, err, "manifest signature is invalid", "output was:\n%s", out)
	require.Contains(t, stderr, restoreRefusedEventWire+" class=signature host="+refusalTestHost(t))
	require.Contains(t, stderr, "there is no target database yet")
	require.NoFileExists(t, dbPath, "a refused restore must not create a database to record the refusal")
}

// An audit outage on the target: the refusal is returned unchanged, nothing
// is written, and the stderr line says the refusal is not in the chain.
func TestAdminRestore_SQLite_RefusedDuringAuditOutage_RefusalUnchanged(t *testing.T) {
	refusalTestSetup(t)
	archive := i6TamperManifestCreatedAt(t, refusalSQLiteArchive(t, ""))
	cfg, dbPath := refusalSQLiteTarget(t, true)
	withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, restoreRefusedEventWire) })
	out, stderr, err := runRefusalRestore(t, archive)
	require.ErrorContains(t, err, "manifest signature is invalid", "output was:\n%s", out)
	require.NotContains(t, err.Error(), "audit", "the outage must not change the refusal")
	require.Contains(t, stderr, "the audit write failed")
	withProbeDB(t, dbPath, func(db *gorm.DB) { require.Empty(t, refusalRows(t, db)) })
}

// PostgreSQL: a target with an audit schema records the refusal; a fresh
// database records nothing and gains no schema.
func TestAdminRestore_Postgres_Refused_WritesRefusalEvent(t *testing.T) {
	refusalTestSetup(t)
	base := pgAdminTestDSN(t)
	good := refusalPostgresArchive(t, pgAdminIsolatedDatabaseDSN(t, base), "")
	tampered := i6TamperManifestCreatedAt(t, good)

	t.Run("signature", func(t *testing.T) {
		dstDSN := refusalPostgresTarget(t, base, true)
		out, stderr, err := runRefusalRestore(t, tampered)
		require.ErrorContains(t, err, "manifest signature is invalid", "output was:\n%s", out)
		require.NotContains(t, stderr, "not recorded in the audit chain")
		requireOneRefusalRow(t, refusalRows(t, pgAdminRawOpen(t, dstDSN)), "signature", err)
	})

	t.Run("fresh database", func(t *testing.T) {
		dstDSN := refusalPostgresTarget(t, base, false)
		_, stderr, err := runRefusalRestore(t, tampered)
		require.ErrorContains(t, err, "manifest signature is invalid")
		require.Contains(t, stderr, "the target database has no audit chain yet")
		var tables int
		require.NoError(t, pgAdminRawOpen(t, dstDSN).Raw("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema()").Scan(&tables).Error)
		require.Zero(t, tables, "a refused restore must not create a schema to record the refusal")
	})
}

// The archive path the restore read stays out of the record, and a missing
// archive is not a refusal of an opened archive: nothing is recorded.
func TestAdminRestore_SQLite_MissingArchive_NotRecorded(t *testing.T) {
	refusalTestSetup(t)
	_, dbPath := refusalSQLiteTarget(t, true)
	restoreInput = dbPath + ".no-such-archive.tar.gz"
	restoreOverwriteExisting, restoreReplaceExistingData = true, true
	var err error
	stderr := captureStderr(t, func() {
		_, err = captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	})
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NotContains(t, stderr, restoreRefusedEventWire)
	withProbeDB(t, dbPath, func(db *gorm.DB) { require.Empty(t, refusalRows(t, db)) })
}
