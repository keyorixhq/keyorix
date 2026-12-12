// local_race_notfound_test.go — the race-only "the row vanished mid-write" arms of the
// share and secret-ACL writes answer with their typed not-found sentinel, matched by
// errors.Is and never by the translated text. Each arm is reached by soft-deleting the
// row from a GORM callback INSIDE the open transaction, at the exact statement the race
// would land on, so the arm runs deterministically on SQLite.
package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// softDeleteInTx soft-deletes the row id of table through tx's own connection, so the
// delete is part of the transaction the callback fires in (the test DBs hold one
// connection, a second handle would deadlock) and the statement that follows sees it.
func softDeleteInTx(tx *gorm.DB, table string, id uint) {
	if tx.Error != nil {
		return
	}
	_, err := tx.Statement.ConnPool.ExecContext(tx.Statement.Context,
		"UPDATE "+table+" SET deleted_at = ? WHERE id = ?", time.Now().UTC(), id)
	if err != nil {
		_ = tx.AddError(err)
	}
}

func newRaceShareStore(t *testing.T) (*LocalStorage, *gorm.DB) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&models.User{}, &models.Group{}, &models.UserGroup{},
		&models.SecretNode{}, &models.ShareRecord{}))
	require.NoError(t, db.Create(&models.User{ID: 1, Username: "owner", Email: "o@x.io"}).Error)
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "grantee", Email: "g@x.io"}).Error)
	require.NoError(t, db.Create(&models.SecretNode{
		ID: 100, Name: "s", ProjectID: 1, EnvironmentID: 1, OwnerID: 1, Status: "active", Type: "password",
	}).Error)
	return NewLocalStorage(db), db
}

// CreateShareRecord: the secret is deleted after the share is written and before the
// closing lockLiveParent re-check (local_sharing.go, "!live" arm).
func TestCreateShareRecord_SecretDeletedBeforeLivenessRecheck_TypedNotFound(t *testing.T) {
	ls, db := newRaceShareStore(t)
	require.NoError(t, db.Callback().Create().After("gorm:create").Register("test:delete-node-after-share", func(tx *gorm.DB) {
		if tx.Statement.Table == "share_records" {
			softDeleteInTx(tx, "secret_nodes", 100)
		}
	}))

	_, err := ls.CreateShareRecord(context.Background(),
		&models.ShareRecord{SecretID: 100, RecipientID: 2, OwnerID: 1, Permission: "read"})

	require.Error(t, err)
	assert.ErrorIs(t, err, storage.ErrSecretNotFound)
	var shares int64
	require.NoError(t, db.Model(&models.ShareRecord{}).Count(&shares).Error)
	assert.Zero(t, shares, "the share written before the re-check must roll back with the transaction")
}

// UpdateShareRecord: the share is revoked between the read and the column-scoped
// UPDATE, which then matches no row (local_sharing.go, "RowsAffected != 1" arm).
func TestUpdateShareRecord_RevokedBetweenReadAndWrite_TypedNotFound(t *testing.T) {
	ls, db := newRaceShareStore(t)
	ctx := context.Background()
	created, err := ls.CreateShareRecord(ctx, &models.ShareRecord{SecretID: 100, RecipientID: 2, OwnerID: 1, Permission: "read"})
	require.NoError(t, err)
	require.NoError(t, db.Callback().Update().Before("gorm:update").Register("test:revoke-share-before-update", func(tx *gorm.DB) {
		if tx.Statement.Table == "share_records" {
			softDeleteInTx(tx, "share_records", created.ID)
		}
	}))

	_, err = ls.UpdateShareRecord(ctx, &models.ShareRecord{ID: created.ID, Permission: "write"})

	require.Error(t, err)
	assert.ErrorIs(t, err, storage.ErrShareNotFound)
	assert.Equal(t, i18n.T("ErrorShareNotFound", nil), err.Error(), "the message stays the translated text, only the type is new")
}

// CreateOrUpdateSecretACL, first re-check: the secret is deleted after the ACL upsert and
// before lockLiveParent (local_secret_acl.go, "!live" arm).
func TestCreateOrUpdateSecretACL_SecretDeletedBeforeLivenessRecheck_TypedNotFound(t *testing.T) {
	ls, secretID := newACLStore(t)
	require.NoError(t, ls.db.Callback().Create().After("gorm:create").Register("test:delete-node-after-acl", func(tx *gorm.DB) {
		if tx.Statement.Table == "secret_acls" {
			softDeleteInTx(tx, "secret_nodes", secretID)
		}
	}))

	err := ls.CreateOrUpdateSecretACL(context.Background(),
		&models.SecretACL{SecretID: secretID, UserID: 10, Permissions: `["secrets.read"]`, GrantedBy: 1})

	require.Error(t, err)
	assert.ErrorIs(t, err, storage.ErrSecretNotFound)
	var acls int64
	require.NoError(t, ls.db.Model(&models.SecretACL{}).Count(&acls).Error)
	assert.Zero(t, acls, "the ACL written before the re-check must roll back with the transaction")
}

// CreateOrUpdateSecretACL, second re-check: the node vanishes from the project_id read
// that follows the lock (local_secret_acl.go, second "!found" arm). Under a real FOR
// SHARE lock this cannot happen on Postgres; the arm is the fail-closed answer if it
// ever did, so it must still be the typed not-found rather than a bare error.
func TestCreateOrUpdateSecretACL_SecretGoneAfterLock_TypedNotFound(t *testing.T) {
	ls, secretID := newACLStore(t)
	reads := 0
	require.NoError(t, ls.db.Callback().Query().Before("gorm:query").Register("test:delete-node-before-third-read", func(tx *gorm.DB) {
		if tx.Statement.Table != "secret_nodes" {
			return
		}
		// 1: secretNodeProjectID, 2: lockLiveParent, 3: the project_id read under the lock.
		if reads++; reads == 3 {
			softDeleteInTx(tx, "secret_nodes", secretID)
		}
	}))

	err := ls.CreateOrUpdateSecretACL(context.Background(),
		&models.SecretACL{SecretID: secretID, UserID: 10, Permissions: `["secrets.read"]`, GrantedBy: 1})

	require.Error(t, err)
	assert.Equal(t, 3, reads, "the callback must have fired on the third secret_nodes read")
	assert.ErrorIs(t, err, storage.ErrSecretNotFound)
}
