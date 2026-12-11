// restore_archive_rotation_protocol_test.go: admin restore refuses an archive
// whose database records a DEK rotation protocol this binary cannot honour
// (#5295): newer than its own, or not an integer. The refusal is recorded as
// class rotation-protocol (#5332). An archive recording the same protocol
// restores. Fixtures: restore_refusal_helpers_test.go.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.
package admin

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/encryption"
)

// thisBinaryRotationProtocol is internal/encryption's dekRotationProtocol;
// the "same protocol" test fails if the two drift apart.
const thisBinaryRotationProtocol = 4

func TestAdminRestore_SQLite_ArchiveRecordsSameRotationProtocol_Restores(t *testing.T) {
	refusalTestSetup(t)
	archive := refusalSQLiteArchive(t, strconv.Itoa(thisBinaryRotationProtocol))
	_, dbPath := refusalSQLiteTarget(t, false)
	out, stderr, err := runRefusalRestore(t, archive)
	require.NoError(t, err, "output was:\n%s\nstderr:\n%s", out, stderr)
	require.NotContains(t, stderr, restoreRefusedEventWire)
	withProbeDB(t, dbPath, func(db *gorm.DB) { require.Empty(t, refusalRows(t, db)) })
}

func TestAdminRestore_SQLite_ArchiveRecordsNewerRotationProtocol_Refused(t *testing.T) {
	refusalTestSetup(t)
	archive := refusalSQLiteArchive(t, strconv.Itoa(thisBinaryRotationProtocol+1))
	_, dbPath := refusalSQLiteTarget(t, true)
	out, _, err := runRefusalRestore(t, archive)
	require.ErrorIs(t, err, encryption.ErrRotationProtocolTooOld, "output was:\n%s", out)
	require.ErrorContains(t, err, "backup archive's database")
	require.ErrorContains(t, err, "nothing was changed")
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		requireOneRefusalRow(t, refusalRows(t, db), "rotation-protocol", err)
		var marker int64
		require.NoError(t, db.Raw("SELECT COUNT(*) FROM system_metadata WHERE key = ? AND value = ?",
			encryption.DEKRotationProtocolKey, strconv.Itoa(thisBinaryRotationProtocol+1)).Scan(&marker).Error)
		require.Zero(t, marker, "the refused archive's marker must not reach the target")
	})
}

func TestAdminRestore_SQLite_ArchiveRecordsNonIntegerRotationProtocol_Refused(t *testing.T) {
	refusalTestSetup(t)
	archive := refusalSQLiteArchive(t, "5-beta")
	_, dbPath := refusalSQLiteTarget(t, true)
	out, _, err := runRefusalRestore(t, archive)
	require.ErrorIs(t, err, encryption.ErrRotationProtocolTooOld, "output was:\n%s", out)
	require.ErrorContains(t, err, "backup archive's database")
	withProbeDB(t, dbPath, func(db *gorm.DB) { requireOneRefusalRow(t, refusalRows(t, db), "rotation-protocol", err) })
}

func TestAdminRestore_Postgres_ArchiveRecordsNewerRotationProtocol_Refused(t *testing.T) {
	refusalTestSetup(t)
	base := pgAdminTestDSN(t)
	archive := refusalPostgresArchive(t, pgAdminIsolatedDatabaseDSN(t, base), strconv.Itoa(thisBinaryRotationProtocol+1))
	dstDSN := refusalPostgresTarget(t, base, true)
	out, _, err := runRefusalRestore(t, archive)
	require.ErrorIs(t, err, encryption.ErrRotationProtocolTooOld, "output was:\n%s", out)
	require.ErrorContains(t, err, "backup archive's database")
	requireOneRefusalRow(t, refusalRows(t, pgAdminRawOpen(t, dstDSN)), "rotation-protocol", err)
}
