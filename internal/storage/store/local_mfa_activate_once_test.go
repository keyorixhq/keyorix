package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestActivateMFASecret_OnlyOnce runs on SQLite and, when KEYORIX_TEST_PG_DSN is set,
// on Postgres: ActivateMFASecret matches only a PENDING row, so of two activations of
// the same secret (two concurrent ActivateMFA calls that both read MFAEnabled=false)
// only the first reports matched and goes on to commit a recovery-code set.
func TestActivateMFASecret_OnlyOnce(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		checkActivateMFASecretOnce(t, newStoreS3(t, "mfa_activate_once", &models.MFASecret{}))
	})
	t.Run("postgres", func(t *testing.T) {
		db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
		require.NoError(t, db.AutoMigrate(&models.MFASecret{}))
		checkActivateMFASecretOnce(t, NewLocalStorage(db))
	})
}

func checkActivateMFASecretOnce(t *testing.T, ls *LocalStorage) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, ls.UpsertMFASecret(ctx, &models.MFASecret{UserID: 7, SecretEnc: []byte("pending"), SecretMeta: []byte("m")}))
	matched, err := ls.ActivateMFASecret(ctx, 7, []byte("pending"))
	require.NoError(t, err)
	require.True(t, matched, "control: a pending secret activates")
	matched, err = ls.ActivateMFASecret(ctx, 7, []byte("pending"))
	require.NoError(t, err)
	require.False(t, matched, "an already-activated secret was activated again")
	s, err := ls.GetMFASecret(ctx, 7)
	require.NoError(t, err)
	require.True(t, s.Activated)
}
