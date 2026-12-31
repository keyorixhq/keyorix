package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// INFOSEC-VERSION-RETENTION-1: secrets.keep_versions is optional (unset keeps every
// version) and, when set, at least MinKeepVersions.

func TestValidate_KeepVersions_UnsetKeepsEveryVersion(t *testing.T) {
	c := validLocalConfig()
	require.NoError(t, c.Validate())
	assert.Nil(t, c.Secrets.KeepVersions, "Validate must not invent a limit")
}

func TestValidate_KeepVersions_AcceptsTwoAndAbove(t *testing.T) {
	for _, keep := range []int{MinKeepVersions, 3, 50} {
		c := validLocalConfig()
		c.Secrets.KeepVersions = &keep
		require.NoError(t, c.Validate(), "keep_versions %d", keep)
		assert.Equal(t, keep, *c.Secrets.KeepVersions)
	}
}

func TestValidate_KeepVersions_RefusesBelowTwoWithAReason(t *testing.T) {
	for _, keep := range []int{-3, 0, 1} {
		c := validLocalConfig()
		c.Secrets.KeepVersions = &keep
		err := c.Validate()
		require.Error(t, err, "keep_versions %d", keep)
		assert.Contains(t, err.Error(), "secrets.keep_versions")
		assert.Contains(t, err.Error(), "must be at least 2")
		assert.Contains(t, err.Error(), "rollback")
	}
}

// The key loads from a config file, and the value loaded is the one Validate (run by
// the server at boot, server/main.go) refuses below 2.
func TestLoad_KeepVersions(t *testing.T) {
	cfg, err := Load(writeRemovedSettingsConfig(t, "secrets:\n  keep_versions: 4\n"))
	require.NoError(t, err)
	require.NotNil(t, cfg.Secrets.KeepVersions)
	assert.Equal(t, 4, *cfg.Secrets.KeepVersions)

	cfg, err = Load(writeRemovedSettingsConfig(t, "secrets:\n  keep_versions: 1\n"))
	require.NoError(t, err)
	require.NotNil(t, cfg.Secrets.KeepVersions)
	cfg.Storage.Type, cfg.Storage.Database.Path = "local", "/tmp/keyorix.db"
	require.Error(t, cfg.Validate())
}
