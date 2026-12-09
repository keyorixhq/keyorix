package config

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata/upgrade-v096 holds the two keyorix.yaml files the v0.96.3 tag's own
// `keyorix-server admin init` writes (default and --dev), byte for byte. They
// carry secrets.chunking and secrets.limits.max_secrets_per_user, which 0.98.0 removed
// (they were deprecated and ignored since v0.97.0, #3743).
//
// An operator who upgrades without touching the file must get the load failure that
// names each removed key by its full path and says to remove it (not the generic "check
// its spelling" unknown-key error), and nothing else: no other key in a v0.96.3
// generated config is removed.
func TestLoad_V096GeneratedConfigsAreRefusedNamingBothRemovedKeys(t *testing.T) {
	for _, name := range []string{"keyorix.yaml", "keyorix.dev.yaml"} {
		t.Run(name, func(t *testing.T) {
			path, err := filepath.Abs(filepath.Join("testdata", "upgrade-v096", name))
			require.NoError(t, err)

			cfg, err := Load(path)
			require.Error(t, err)
			assert.Nil(t, cfg)
			for _, key := range []string{"secrets.chunking", "secrets.limits.max_secrets_per_user"} {
				assert.Contains(t, err.Error(), `"`+key+`"`, "a rejected v0.96 key is named by its full path")
			}
			assert.Contains(t, err.Error(), "remove ", "a rejected v0.96 key says what to do")
			assert.NotContains(t, err.Error(), "unknown key", "not the generic unknown-key error")
			assert.Contains(t, err.Error(), "2 key(s)", "no other key of a v0.96.3 generated config is refused: %v", err)
		})
	}
}
