package encryption

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRefuseLegacyServiceAccountTables_FailsClosedOnProbeError: when the
// catalog cannot be read, the pre-rotation check refuses instead of reading
// the failure as "no retired table" and letting the rotation run
// (INV-ENCRYPTION-table-checks-fail-closed). A closed database makes gorm's
// HasTable report every table absent; tableprobe.Exists returns the error.
func TestRefuseLegacyServiceAccountTables_FailsClosedOnProbeError(t *testing.T) {
	db := newTestDB(t)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	err = refuseLegacyServiceAccountTables(db, "rotate the DEK")
	require.Error(t, err, "a failed table probe must refuse, not pass as \"no retired table\"")
	require.Contains(t, err.Error(), "refusing to rotate the DEK")
}
