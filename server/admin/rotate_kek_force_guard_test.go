package admin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestRefuseForcedKEKChange_DecisionTable: the refusal applies only on
// PostgreSQL and only when --force went past the database lock; SQLite (one
// host, its own key-directory lock) is unaffected.
func TestRefuseForcedKEKChange_DecisionTable(t *testing.T) {
	defer func() { lockBypass = "" }()
	for _, tc := range []struct {
		storage, bypass string
		refused         bool
	}{
		{"postgres", "held by another process", true},
		{"postgresql", "held by another process", true},
		{"postgres", "", false},
		{"sqlite", "held by another process", false},
		{"sqlite", "", false},
	} {
		lockBypass = tc.bypass
		cfg := &config.Config{}
		cfg.Storage.Type = tc.storage
		err := refuseForcedKEKChange(cfg, "admin encryption rotate-kek")
		if tc.refused {
			require.Error(t, err, "%s bypass=%q", tc.storage, tc.bypass)
			assert.Contains(t, err.Error(), "admin encryption rotate-kek")
			assert.Contains(t, err.Error(), tc.bypass)
			assert.NotContains(t, err.Error(), "postgres://", "the refusal must not repeat a DSN")
		} else {
			assert.NoError(t, err, "%s bypass=%q", tc.storage, tc.bypass)
		}
	}
}
