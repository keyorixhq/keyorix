package handlers

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/cryptoinventory"
)

// FABLE-INFOSEC-CLAIMS-1 D-A: `admin backup` leaves the Shamir share files out
// of the archive (keyfiles.BackupRegistry), so a shamir install's backup asset
// is credited like any other and carries no plaintext-shares warning. Before,
// the archive held the shares (#3754) and the asset failed closed.
func TestCryptoInventoryHandler_BackupWithShamirShareFilesNotArchived(t *testing.T) {
	f := newCryptoInvFixture(t)
	dir := t.TempDir()
	f.cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "tpm",
		Fallbacks: []config.KeyProviderConfig{{Type: "shamir",
			ShamirShareFiles: []string{filepath.Join(dir, "s1"), filepath.Join(dir, "s2"), filepath.Join(dir, "s3")}}}}

	w := f.get(t, "", true)
	require.Equal(t, http.StatusOK, w.Code)
	var env struct {
		Data cryptoinventory.Inventory `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	var backup *cryptoinventory.Asset
	for i := range env.Data.Assets {
		if env.Data.Assets[i].ID == "backup-archive" {
			backup = &env.Data.Assets[i]
		}
	}
	require.NotNil(t, backup, "backup asset missing")
	assert.NotContains(t, backup.Notes, "Shamir", "the archive no longer carries share files")
	for _, w := range env.Data.Warnings {
		assert.NotContains(t, w, "Shamir KEK share file", "no share files are archived: %v", env.Data.Warnings)
	}
}
