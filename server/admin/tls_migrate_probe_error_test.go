package admin

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRequireNoOtherCA_ProbeErrorIsReturned: when the catalog query fails (a
// closed handle) the migration is refused with the error. Reading it as "no CA
// table" would let `admin tls migrate` pass with an existing private CA for
// other names unread (#5095, #5184).
func TestRequireNoOtherCA_ProbeErrorIsReturned(t *testing.T) {
	newTLSInstall(t)
	cfg, err := loadConfig()
	require.NoError(t, err)
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	fp, err := requireNoOtherCAIn(db, cfg, []string{"other.example"})
	require.Error(t, err)
	assert.Empty(t, fp)
	assert.Contains(t, err.Error(), "check whether the database holds a private CA")
}

// TestRequireNoOtherCA_OtherNamesRefused: the readable side of the same check:
// the CA newTLSInstall created covers other names, so a migration with
// different names is refused.
func TestRequireNoOtherCA_OtherNamesRefused(t *testing.T) {
	newTLSInstall(t)
	cfg, err := loadConfig()
	require.NoError(t, err)
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)

	_, err = requireNoOtherCAIn(db, cfg, []string{"other.example"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already holds a private CA")
}
