package store

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// The parent/issuer re-read of a token mint (F-042-1) reports a missing row as
// the domain not-found, so core answers "no longer live", not a storage fault;
// a present row is returned as stored.
func TestTokenLineageLock_ReadsRowAndMissingRowIsNotFound(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&models.PersonalAccessToken{}, &models.MachineIdentityCredential{}))
	ls := NewLocalStorage(db)
	ctx := context.Background()

	_, err = ls.LockPersonalAccessTokenForShare(ctx, 4242)
	require.True(t, errors.Is(err, storage.ErrPersonalAccessTokenNotFound), "got %v", err)
	_, err = ls.LockMachineIdentityCredentialForShare(ctx, 4242)
	require.True(t, errors.Is(err, storage.ErrMachineCredentialNotFound), "got %v", err)

	pat := &models.PersonalAccessToken{UserID: 1, Name: "p", TokenHash: "h1", TokenPrefix: "kx_pat_x", Revoked: true}
	require.NoError(t, db.Create(pat).Error)
	gotPAT, err := ls.LockPersonalAccessTokenForShare(ctx, pat.ID)
	require.NoError(t, err)
	require.True(t, gotPAT.Revoked)
	cred := &models.MachineIdentityCredential{MachineIdentityID: 1, Name: "c", TokenHash: "h2", TokenPrefix: "kx_machine_x", Revoked: true}
	require.NoError(t, db.Create(cred).Error)
	gotCred, err := ls.LockMachineIdentityCredentialForShare(ctx, cred.ID)
	require.NoError(t, err)
	require.True(t, gotCred.Revoked)
}
