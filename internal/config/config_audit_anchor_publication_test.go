package config

import (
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
