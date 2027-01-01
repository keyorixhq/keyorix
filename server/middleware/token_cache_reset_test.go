package middleware

import (
	"testing"
	"time"
)

// resetTokenCacheForTest must drop the eviction markers too: they carry timestamps
// (fake-clock ones under synctest) that would otherwise leak into later tests.
func TestResetTokenCacheForTest_ClearsEvictionMarkers(t *testing.T) {
	tokenCacheMu.Lock()
	clearedAt[tokenKey("kxm_reset_marker")] = time.Now()
	userEvictedAt[9002] = time.Now()
	tokenCacheMu.Unlock()

	resetTokenCacheForTest(t)

	tokenCacheMu.Lock()
	defer tokenCacheMu.Unlock()
	if len(clearedAt) != 0 {
		t.Errorf("clearedAt has %d entries after reset, want 0", len(clearedAt))
	}
	if len(userEvictedAt) != 0 {
		t.Errorf("userEvictedAt has %d entries after reset, want 0", len(userEvictedAt))
	}
}
