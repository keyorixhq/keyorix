package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestRetentionNow_ClockSource: PostgreSQL gives the database's clock, whatever
// the core's own clock says; SQLite keeps the core's (host) clock.
func TestRetentionNow_ClockSource(t *testing.T) {
	ctx := context.Background()
	ahead := time.Now().UTC().AddDate(0, 0, 40)

	t.Run("sqlite", func(t *testing.T) {
		c, _, fixed := newReanchorTestCore(t)
		got, err := c.RetentionNow(ctx)
		require.NoError(t, err)
		assert.True(t, got.Equal(fixed), "SQLite keeps the host clock: got %s, want %s", got, fixed)
	})
	t.Run("postgres", func(t *testing.T) {
		db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
		c := NewKeyorixCore(store.NewLocalStorage(db))
		// A replica whose host clock (and so its core clock) is 40 days ahead.
		setRetentionHostClock(t, func() time.Time { return ahead })
		c.now = func() time.Time { return ahead }
		got, err := c.RetentionNow(ctx)
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now(), got, 5*time.Minute, "PostgreSQL gives the database clock, not the drifted host's")
	})
	t.Run("postgres frozen core clock", func(t *testing.T) {
		// A test that freezes the core clock keeps its instant on PostgreSQL
		// (the existing frozen-clock purge tests rely on it).
		db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
		c := NewKeyorixCore(store.NewLocalStorage(db))
		frozen := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		c.now = func() time.Time { return frozen }
		got, err := c.RetentionNow(ctx)
		require.NoError(t, err)
		assert.WithinDuration(t, frozen, got, 5*time.Minute)
	})
}

func setRetentionHostClock(t *testing.T, clock func() time.Time) {
	t.Helper()
	orig := retentionHostClock
	t.Cleanup(func() { retentionHostClock = orig })
	retentionHostClock = clock
}
