package http

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// seedSession inserts a session through the storage layer, so its token is stored
// hashed exactly as production does. A raw db.Create of a plaintext SessionToken no
// longer authenticates — GetSession looks the presented token up by its hash. Like
// every production writer it sets expires_at: a NULL access window is refused (#5786).
func seedSession(t *testing.T, db *gorm.DB, userID uint, token string) {
	t.Helper()
	exp := time.Now().Add(24 * time.Hour)
	_, err := store.NewLocalStorage(db).CreateSession(context.Background(), &models.Session{UserID: userID, SessionToken: token, ExpiresAt: &exp})
	require.NoError(t, err)
}
