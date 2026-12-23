// secret_metadata_cache_evict_unit_test.go — #5924: the cache-level halves of
// the fix (the eviction token and the TTL sweep). They use the cache's new
// primitives directly, so they live apart from the delete-path tests in
// secret_metadata_cache_evict_test.go, which use only the public store API.
package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// A fill whose reads began before the eviction must be refused.
func TestSecretMetadataCache_FillStartedBeforeEvictionIsRefused(t *testing.T) {
	t.Parallel()
	c := newSecretMetadataCache()
	tok := c.token()
	c.evictSecrets([]uint{7})

	c.setNodeAt(tok, 7, nodeGeneration{}, &models.SecretNode{})
	c.setVersionAt(tok, 7, versionsGeneration{}, &models.SecretVersion{EncryptedValue: []byte("ct")})
	c.setScheduleAt(tok, 7, secretScheduleCacheEntry{schedule: &models.SecretAccessSchedule{}})
	c.mu.Lock()
	require.Zero(t, len(c.nodes)+len(c.versions)+len(c.schedules), "a pre-eviction read put the row back")
	c.mu.Unlock()

	c.setNodeAt(c.token(), 7, nodeGeneration{}, &models.SecretNode{})
	c.mu.Lock()
	require.Len(t, c.nodes, 1, "a fill that started after the eviction must be accepted")
	c.mu.Unlock()
}

// TTL residency: an entry nobody reads again is gone after TTL + sweep interval.
func TestSecretMetadataCache_SweepDropsExpiredEntriesWithoutAnyRead(t *testing.T) {
	t.Parallel()
	clock := time.Unix(1_700_000_000, 0)
	c := boundTestCache(100, 5*time.Minute, &clock)
	var armed []func()
	c.afterFunc = func(d time.Duration, f func()) {
		require.Equal(t, c.sweepEvery, d)
		armed = append(armed, f)
	}

	c.setNode(1, nodeGeneration{}, &models.SecretNode{})
	c.setVersion(1, versionsGeneration{}, &models.SecretVersion{EncryptedValue: []byte("ct")})
	c.setSchedule(1, secretScheduleCacheEntry{schedule: &models.SecretAccessSchedule{}})
	require.Len(t, armed, 1, "the first store arms exactly one sweep")

	// Inside the TTL a sweep keeps the entries and re-arms.
	clock = clock.Add(4 * time.Minute)
	armed[0]()
	c.mu.Lock()
	require.Equal(t, 3, len(c.nodes)+len(c.versions)+len(c.schedules), "inside the TTL the entries are kept")
	c.mu.Unlock()
	require.Len(t, armed, 2, "entries remain, so the sweep re-arms")

	// Past the TTL nobody reads, and a sweep alone empties the cache.
	clock = clock.Add(2 * time.Minute)
	armed[1]()
	c.mu.Lock()
	require.Zero(t, len(c.nodes)+len(c.versions)+len(c.schedules), "expired ciphertext still resident")
	require.False(t, c.sweepArmed, "an empty cache disarms the sweep")
	c.mu.Unlock()
	require.Len(t, armed, 2, "no re-arm once empty")

	// A later store arms again.
	c.setNode(2, nodeGeneration{}, &models.SecretNode{})
	require.Len(t, armed, 3)
}

// Every fill outside the cache file must publish through a set*At call that
// carries the token taken before its read; the unconditional setters exist for
// the cache's own tests only.
func TestSecretCacheFillsAreEvictionGuarded(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || name == "secret_metadata_cache.go" {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		f, err := parser.ParseFile(fset, name, src, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "setNode", "setVersion", "setSchedule":
				t.Errorf("%s: %s publishes a cache entry without an eviction token; use %sAt(tok, ...) with tok taken before the read",
					fset.Position(call.Pos()), sel.Sel.Name, sel.Sel.Name)
			case "setNodeAt", "setVersionAt", "setScheduleAt":
				checked++
			}
			return true
		})
	}
	require.GreaterOrEqual(t, checked, 5, "the guard saw no guarded fills: it is not scanning the fill sites")
}
