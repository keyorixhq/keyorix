package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuthFallbackLimiter_ReserveBelow pins the contract of reserveBelow
// directly on the limiter: it records an attempt only while the key has fewer
// than limit unmirrored attempts in the window and room left under maxPerKey; a
// refusal records nothing and evicts nothing. (The end-to-end case is
// TestBudgetAdmit_PendingMirrorsCannotLetAWriteFailureEvictAnAdmittedAttempt.)
func TestAuthFallbackLimiter_ReserveBelow(t *testing.T) {
	const (
		window    = time.Hour
		limit     = 2
		maxPerKey = 4 * limit
	)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	since := func(at time.Time) time.Time { return at.Add(-window) }

	t.Run("refuses at the limit and records nothing", func(t *testing.T) {
		f := newAuthFallbackLimiter(8)
		for range limit {
			id, ok := f.reserveBelow("k", now, window, maxPerKey, limit)
			require.True(t, ok)
			assert.NotZero(t, id)
		}
		id, ok := f.reserveBelow("k", now, window, maxPerKey, limit)
		assert.False(t, ok)
		assert.Zero(t, id)
		assert.Equal(t, limit, f.count("k", since(now), true), "a refusal adds no attempt")
	})

	t.Run("a zero limit admits nothing", func(t *testing.T) {
		f := newAuthFallbackLimiter(8)
		_, ok := f.reserveBelow("k", now, window, maxPerKey, 0)
		assert.False(t, ok)
		assert.Zero(t, f.count("k", since(now), true))
	})

	t.Run("mirrored attempts do not count toward the limit", func(t *testing.T) {
		f := newAuthFallbackLimiter(8)
		for i := range 3 {
			f.mirror("k", now, window, maxPerKey, uint(100+i))
		}
		_, ok := f.reserveBelow("k", now, window, maxPerKey, limit)
		assert.True(t, ok, "three mirrors, no unmirrored attempt: below the limit")
		assert.Equal(t, 4, f.count("k", since(now), true))
	})

	t.Run("a full window refuses and evicts no admitted mirror", func(t *testing.T) {
		f := newAuthFallbackLimiter(8)
		const storedFirst = uint(500)
		for i := range maxPerKey {
			f.mirror("k", now, window, maxPerKey, storedFirst+uint(i))
		}
		id, ok := f.reserveBelow("k", now, window, maxPerKey, limit)
		assert.False(t, ok, "the unmirrored count is 0, but the window is full")
		assert.Zero(t, id)
		assert.Equal(t, maxPerKey, f.count("k", since(now), true))
		f.mu.Lock()
		_, oldestKept := f.byStored[storedFirst]
		f.mu.Unlock()
		assert.True(t, oldestKept, "the oldest mirror is still indexed: nothing was evicted")
	})

	t.Run("attempts older than the window no longer count", func(t *testing.T) {
		f := newAuthFallbackLimiter(8)
		old := now.Add(-2 * window)
		for range limit {
			_, ok := f.reserveBelow("k", old, window, maxPerKey, limit)
			require.True(t, ok)
		}
		_, ok := f.reserveBelow("k", old, window, maxPerKey, limit)
		require.False(t, ok, "at the limit inside its own window")
		_, ok = f.reserveBelow("k", now, window, maxPerKey, limit)
		assert.True(t, ok, "the old attempts fell out of the window")
		assert.Equal(t, 1, f.count("k", since(now), true))
	})

	t.Run("another key is unaffected", func(t *testing.T) {
		f := newAuthFallbackLimiter(8)
		for range limit {
			_, ok := f.reserveBelow("k", now, window, maxPerKey, limit)
			require.True(t, ok)
		}
		_, ok := f.reserveBelow("other", now, window, maxPerKey, limit)
		assert.True(t, ok)
	})
}
