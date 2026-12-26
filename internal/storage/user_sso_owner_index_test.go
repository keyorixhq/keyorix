package storage

// INFOSEC-SSO-BINDING-1 (schema epoch 17): users.sso_provider/sso_subject and
// uniq_users_sso_owner_active. One SSO identity owns at most one live account, so
// GetUserBySSOOwner is never ambiguous; a deleted account frees its owner, and a
// subject-less SAML binding (sso_subject empty) is outside the index. The upgrade
// path (an old snapshot gaining the columns) is covered by the schema parity guard
// and FuzzUpgradeFromOldSchema.

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestMigrateDatabase_UserSSOOwnerIndex(t *testing.T) {
	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "sso-owner.db"))
	require.NoError(t, err)
	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db))
	require.NoError(t, f.migrateDatabase(db), "re-running the migration must be a no-op")

	m := db.Migrator()
	require.True(t, m.HasColumn(&models.User{}, "SSOProvider"))
	require.True(t, m.HasColumn(&models.User{}, "SSOSubject"))
	require.True(t, indexExists(db, "uniq_users_sso_owner_active"))

	seq := 0
	mk := func(provider, subject string) error {
		seq++
		n := fmt.Sprintf("sso-owner-%d", seq)
		return db.Create(&models.User{Username: n, UsernameFolded: n, Email: n + "@x.io", EmailFolded: n + "@x.io",
			SSOProvider: provider, SSOSubject: subject}).Error
	}

	require.NoError(t, mk("okta", "sub-1"))
	require.Error(t, mk("okta", "sub-1"), "a second live account for the same SSO identity must be refused")
	require.NoError(t, mk("okta", "sub-2"), "another subject of the same provider is another identity")
	require.NoError(t, mk("entra", "sub-1"), "the same subject at another provider is another identity")

	require.NoError(t, mk("saml-idp", ""))
	require.NoError(t, mk("saml-idp", ""), "subject-less SAML bindings are outside the index")
	require.NoError(t, mk("", ""))
	require.NoError(t, mk("", ""), "accounts with no owner never collide")

	require.NoError(t, db.Model(&models.User{}).Where("sso_provider = ? AND sso_subject = ?", "okta", "sub-1").
		Update("deleted_at", time.Now().UTC()).Error)
	require.NoError(t, mk("okta", "sub-1"), "a deleted account frees its SSO identity")
}
