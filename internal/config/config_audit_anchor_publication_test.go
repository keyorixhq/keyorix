package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// ADR-127 Amendment 1: audit.anchor_publication.dir is off by default and,
// when set, an absolute clean path.
func TestAuditAnchorPublication_OffByDefault(t *testing.T) {
	c := validLocalConfig()
	require.Empty(t, c.Audit.AnchorPublication.Dir)
	require.NoError(t, validateAuditAnchorPublication(c))
}

func TestAuditAnchorPublication_AbsolutePathAccepted(t *testing.T) {
	c := validLocalConfig()
	c.Audit.AnchorPublication.Dir = "/var/lib/keyorix-anchors"
	require.NoError(t, validateAuditAnchorPublication(c))
}

func TestAuditAnchorPublication_RelativeOrUncleanPathRefused(t *testing.T) {
	for _, dir := range []string{"anchors", "./anchors", "../anchors", "/var/lib/../anchors", "/var/lib/anchors/"} {
		c := validLocalConfig()
		c.Audit.AnchorPublication.Dir = dir
		err := validateAuditAnchorPublication(c)
		require.Error(t, err, "dir %q", dir)
		require.Contains(t, err.Error(), AuditAnchorPublicationSettingName)
	}
}

// A1.4 / A1.5: the key is in the start-to-start settings diff, "false" when off.
func TestAnchorPublication_SettingTracked(t *testing.T) {
	c := validLocalConfig()
	require.Equal(t, "false", trackedSettingValue(t, c, AuditAnchorPublicationSettingName))
	c.Audit.AnchorPublication.Dir = "/srv/anchors"
	require.Equal(t, "/srv/anchors", trackedSettingValue(t, c, AuditAnchorPublicationSettingName))
}

// The shape check runs where keyorix-server runs it: Load, then Validate
// (server/main.go). Testing validateAuditAnchorPublication alone proved the
// function, not that anything calls it (CONFIG-ANCHOR-VALIDATE-1).
func TestAuditAnchorPublication_RefusedAtConfigLoad(t *testing.T) {
	for _, dir := range []string{"relative/dir", "/a/../b", "/a/b/"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := "storage:\n  type: local\n  database:\n    path: ./secrets.db\naudit:\n  anchor_publication:\n    dir: " + dir + "\n"
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		cfg, err := Load(path)
		require.NoError(t, err, "dir %q", dir)
		err = cfg.Validate()
		require.Error(t, err, "dir %q", dir)
		require.Contains(t, err.Error(), AuditAnchorPublicationSettingName)
	}
}

func TestAuditAnchorPublication_AbsoluteAndEmptyAcceptedAtConfigLoad(t *testing.T) {
	for _, extra := range []string{"", "audit:\n  anchor_publication:\n    dir: /var/lib/keyorix-anchors\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := "storage:\n  type: local\n  database:\n    path: ./secrets.db\n" + extra
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		cfg, err := Load(path)
		require.NoError(t, err)
		require.NoError(t, cfg.Validate(), "config %q", extra)
	}
}
