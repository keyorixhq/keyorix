// session_row_validity_test.go — #5786 and #5785 over real storage.
//
// #5786: a session row with a NULL expires_at has no access window, not an
// unlimited one: ValidateSessionToken refuses it as expired and every row-level
// liveness check (SessionCacheHitLiveness, SessionLiveForToken, SessionStillLive)
// reads it as not live. No session writer leaves it NULL.
//
// Control: the same fixture's untouched session validates and is live.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestSessionNullAccessWindow_IsNotValidNorLive(t *testing.T) {
	ctx := context.Background()
	f := newFOAuthFixture(t)
	tok, sid := f.session.SessionToken, f.session.ID

	// Control: the untouched session is accepted everywhere.
	u, _, err := f.c.ValidateSessionToken(ctx, tok)
	require.NoError(t, err)
	require.NotNil(t, u)
	require.True(t, f.c.SessionCacheHitLiveness(ctx, f.user.ID, &sid, tok).SessionLive)

	// Through Save so Session.BeforeSave runs; it leaves a nil ExpiresAt NULL.
	var row models.Session
	require.NoError(t, f.db().First(&row, sid).Error)
	row.ExpiresAt = nil
	require.NoError(t, f.db().Save(&row).Error)

	u, _, err = f.c.ValidateSessionToken(ctx, tok)
	assert.Nil(t, u, "a session with no access window must not authenticate")
	assert.EqualError(t, err, "session expired")

	hit := f.c.SessionCacheHitLiveness(ctx, f.user.ID, &sid, tok)
	assert.NoError(t, hit.SessionErr)
	assert.False(t, hit.SessionLive, "the cache hit must read a NULL expires_at as not live")

	live, err := f.c.SessionLiveForToken(ctx, sid, tok)
	assert.NoError(t, err)
	assert.False(t, live)

	live, err = f.c.SessionStillLive(ctx, sid)
	assert.NoError(t, err)
	assert.False(t, live)
}

