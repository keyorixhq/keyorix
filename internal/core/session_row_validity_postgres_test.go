package core

// session_row_validity_postgres_test.go — #5786 and #5785 on a migrated PostgreSQL
// database (session_row_validity_test.go runs them on SQLite). Skipped without
// KEYORIX_TEST_PG_DSN.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

type srvPGWorld struct {
	c          *KeyorixCore
	db         *gorm.DB
	dana, erin *models.User
	tok        string
	sid        uint
}

// newSRVPGWorld is a core over a migrated Postgres database with two active
// users, dana and erin, and a fresh login session of dana's.
func newSRVPGWorld(t *testing.T) srvPGWorld {
	t.Helper()
	db := pgOpen(t, pgMigratedDatabaseDSN(t, pgTestDSN(t)))
	_ = i18n.InitializeForTesting()
	const pw = "oc1-session-row-validity-pw"
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), int(bcryptCost.Load()))
	require.NoError(t, err)
	newUser := func(name string) *models.User {
		u := &models.User{Username: name, UsernameFolded: name, Email: name + "@example.com", EmailFolded: name + "@example.com",
			PasswordHash: string(hash), AccountState: AccountActive, IsActive: true}
		require.NoError(t, db.Create(u).Error)
		return u
	}
	w := srvPGWorld{db: db, dana: newUser("oc1dana"), erin: newUser("oc1erin")}
	w.c = NewKeyorixCore(store.NewLocalStorage(db))
	s, _, err := w.c.Login(context.Background(), &LoginRequest{Username: w.dana.Username, Password: pw})
	require.NoError(t, err)
	w.tok, w.sid = s.SessionToken, s.ID
	require.True(t, w.c.SessionCacheHitLiveness(context.Background(), w.dana.ID, &w.sid, w.tok).SessionLive,
		"control: the row's owner is live")
	return w
}

// #5786: expires_at is a nullable timestamptz; a NULL must scan to a nil
// ExpiresAt and be refused as on SQLite.
func TestSessionNullAccessWindow_IsNotValidNorLive_Postgres(t *testing.T) {
	w := newSRVPGWorld(t)
	ctx := context.Background()
	u, _, err := w.c.ValidateSessionToken(ctx, w.tok)
	require.NoError(t, err, "control: the untouched session validates")
	require.NotNil(t, u)

	// Through Save so Session.BeforeSave runs; it leaves a nil ExpiresAt NULL.
	var row models.Session
	require.NoError(t, w.db.First(&row, w.sid).Error)
	row.ExpiresAt = nil
	require.NoError(t, w.db.Save(&row).Error)

	u, _, err = w.c.ValidateSessionToken(ctx, w.tok)
	assert.Nil(t, u, "a session with no access window must not authenticate")
	assert.EqualError(t, err, "session expired")
	hit := w.c.SessionCacheHitLiveness(ctx, w.dana.ID, &w.sid, w.tok)
	assert.NoError(t, hit.SessionErr)
	assert.False(t, hit.SessionLive, "the cache hit must read a NULL expires_at as not live")
	live, err := w.c.SessionStillLive(ctx, w.sid)
	assert.NoError(t, err)
	assert.False(t, live)
}

// #5785: the cache hit reads the account by the cached id; a row of another
// account must not keep that cached entry live.
func TestSessionCacheHitLiveness_RowOfAnotherUserIsNotLive_Postgres(t *testing.T) {
	w := newSRVPGWorld(t)
	hit := w.c.SessionCacheHitLiveness(context.Background(), w.erin.ID, &w.sid, w.tok)
	assert.NoError(t, hit.AccountErr)
	assert.True(t, hit.AccountUsable, "precondition: the cached account itself is usable")
	assert.NoError(t, hit.SessionErr, "a row of another account is a verdict, not a failed read")
	assert.False(t, hit.SessionLive, "a session row owned by another user must not keep the cached user's entry live")
}
