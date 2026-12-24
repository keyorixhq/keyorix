package encryption

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestSweepSecretVersions_UnencryptedRowReportedByID proves the DEK sweep reports a
// secret_versions row that carries the plaintext marker by its id, for every
// spelling of the marker, instead of failing to deserialize it, and does not
// rewrite it.
func TestSweepSecretVersions_UnencryptedRowReportedByID(t *testing.T) {
	for _, tc := range []struct {
		name string
		meta any
	}{
		{"sql-null", nil},
		{"empty", ""},
		{"empty-object", "{}"},
		{"json-null", "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestDB(t)
			oldSvc, _ := newTestService(t, "old-passphrase")
			newSvc, _ := newTestService(t, "new-passphrase")
			node := seedSecretNode(t, db, 1)
			seedSecretVersion(t, db, oldSvc, node, 1, 1, "encrypted-value")
			stored := []byte("synthetic-unencrypted-value")
			id := seedSecretVersion(t, db, oldSvc, node, 1, 2, "placeholder")
			require.NoError(t, db.Exec("UPDATE secret_versions SET encrypted_value = ?, encryption_metadata = ? WHERE id = ?", stored, tc.meta, id).Error)

			for _, dryRun := range []bool{true, false} {
				err := db.Transaction(func(tx *gorm.DB) error {
					_, _, serr := sweepSecretVersions(tx, oldSvc.encryptionService, newSvc.encryptionService, newSvc.keyManager.GetKeyVersion(), dryRun)
					return serr
				})
				require.EqualError(t, err, fmt.Sprintf("secret version %d is not encrypted", id), "dryRun=%v", dryRun)
			}

			var row models.SecretVersion
			require.NoError(t, db.First(&row, id).Error)
			require.Equal(t, stored, row.EncryptedValue, "the row is reported, not converted")
		})
	}
}
