package admin

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func TestPosture_AuditAnchorPublication(t *testing.T) {
	t.Run("off on PostgreSQL is one informational line, not a deviation", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Storage.Type = "postgres"
		r := &postureReport{}
		collectAuditAnchorPublicationPosture(cfg, r)
		assert.Empty(t, r.deviations)
		require.Len(t, r.informational, 1)
		assert.Contains(t, r.informational[0], "audit anchor publication is off: a whole-trail rollback is not detected")
	})
	t.Run("off on SQLite says nothing (the witness file covers it)", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Storage.Type = "sqlite"
		r := &postureReport{}
		collectAuditAnchorPublicationPosture(cfg, r)
		assert.Empty(t, r.deviations)
		assert.Empty(t, r.informational)
	})
	t.Run("on with a readable directory is informational", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Storage.Type = "postgres"
		cfg.Storage.Encryption.Enabled = true
		cfg.Audit.AnchorPublication.Dir = t.TempDir()
		r := &postureReport{}
		collectAuditAnchorPublicationPosture(cfg, r)
		assert.Empty(t, r.deviations)
		require.Len(t, r.informational, 1)
		assert.True(t, strings.HasPrefix(r.informational[0], "audit anchor publication: on"), r.informational[0])
	})
	t.Run("on with a missing directory is a deviation", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Storage.Type = "postgres"
		cfg.Storage.Encryption.Enabled = true
		cfg.Audit.AnchorPublication.Dir = filepath.Join(t.TempDir(), "missing")
		r := &postureReport{}
		collectAuditAnchorPublicationPosture(cfg, r)
		require.Len(t, r.deviations, 1)
		assert.Equal(t, "audit-anchor-publication", r.deviations[0].category)
	})
	t.Run("on without a checkpoint key is a deviation, never 'on'", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Storage.Type = "postgres"
		cfg.Audit.AnchorPublication.Dir = t.TempDir()
		r := &postureReport{}
		collectAuditAnchorPublicationPosture(cfg, r)
		assert.Empty(t, r.informational)
		require.Len(t, r.deviations, 1)
		assert.Equal(t, "audit-anchor-publication", r.deviations[0].category)
		assert.Contains(t, r.deviations[0].detail, "no checkpoint key")
	})
}
