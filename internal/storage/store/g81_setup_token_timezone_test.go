// g81_setup_token_timezone_test.go — KFZ-2026-204: LocalStorage.CreateSetupToken
// must store ExpiresAt and ConsumedAt in UTC. Handed a time in a fixed zone with
// a custom name, SQLite wrote text such as "2020-01-01 03:00:00 +0300 plus3" that
// the driver could not scan back, so GetSetupTokenByHash failed on SQLite while
// PostgreSQL returned the row. Not reachable through core (it passes UTC); this
// pins the storage contract.
package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

func TestCreateSetupToken_NamedNonUTCZoneReadsBack(t *testing.T) {
	db := sqlitetest.OpenWithDialector(t, "g81token_", sqlite.Open, &gorm.Config{})
	require.NoError(t, db.AutoMigrate(&models.SetupToken{}))
	ls := NewLocalStorage(db)
	ctx := context.Background()
	zone := time.FixedZone("plus3", 3*60*60)
	expires := time.Date(2030, 1, 1, 3, 0, 0, 1000, zone)
	consumed := expires.Add(-time.Hour)

	_, err := ls.CreateSetupToken(ctx, &models.SetupToken{
		TokenHash: "kfz204-hash", Purpose: "account_setup", State: "active",
		ExpiresAt: expires, CreatedAt: expires.Add(-24 * time.Hour), ConsumedAt: &consumed,
	})
	require.NoError(t, err)

	got, err := ls.GetSetupTokenByHash(ctx, "kfz204-hash")
	require.NoError(t, err, "a token written with a named non-UTC zone must read back")
	assert.True(t, got.ExpiresAt.Equal(expires), "the instant is preserved")
	assert.Equal(t, time.UTC, got.ExpiresAt.Location())
	require.NotNil(t, got.ConsumedAt)
	assert.True(t, got.ConsumedAt.Equal(consumed))
	assert.Equal(t, time.UTC, got.ConsumedAt.Location())
}
