package startup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// byoFilePermConfig is a byo config whose listener's own (unused) pair is 0600,
// with the served byo pair at the given modes.
func byoFilePermConfig(t *testing.T, certMode, keyMode os.FileMode) (*config.Config, string, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(name), mode))
		require.NoError(t, os.Chmod(p, mode))
		return p
	}
	cfg := &config.Config{}
	cfg.Server.HTTP.TLS.Enabled = true
	cfg.Server.HTTP.TLS.CertFile = write("listener.crt", 0o600)
	cfg.Server.HTTP.TLS.KeyFile = write("listener.key", 0o600)
	byoCert, byoKey := write("byo.crt", certMode), write("byo.key", keyMode)
	cfg.Server.Certificates.Source = config.CertSourceBYO
	cfg.Server.Certificates.BYO = config.BYOCertConfig{CertFile: byoCert, KeyFile: byoKey}
	return cfg, byoCert, byoKey
}

// Under source byo the listeners serve byo.cert_file/key_file (ADR-126 2.5), so the
// mounted-input audit covers that pair like a listener pair: an explicit
// enable_file_permission_check refuses on a world-readable byo key or cert, the
// ADR-112 implicit default warns naming the file.
func TestValidateFilePermissions_BYOServedPair(t *testing.T) {
	cfg, _, byoKey := byoFilePermConfig(t, 0o600, 0o644)
	err := validateFilePermissions(cfg, "", false, false, &ValidationResult{})
	require.Error(t, err, "explicit: a world-readable byo key is the served key and must refuse")
	assert.Contains(t, err.Error(), byoKey)

	cfg, byoCert, _ := byoFilePermConfig(t, 0o644, 0o600)
	err = validateFilePermissions(cfg, "", false, false, &ValidationResult{})
	require.Error(t, err, "explicit: a world-readable byo cert is checked like a listener cert")
	assert.Contains(t, err.Error(), byoCert)

	cfg, _, byoKey = byoFilePermConfig(t, 0o600, 0o644)
	result := &ValidationResult{}
	require.NoError(t, validateFilePermissions(cfg, "", false, true, result), "implicit default: a mounted input only warns")
	assert.Contains(t, strings.Join(result.Warnings, "\n"), byoKey)
	assert.Contains(t, strings.Join(result.Warnings, "\n"), "byo TLS key")

	cfg, _, _ = byoFilePermConfig(t, 0o600, 0o600)
	require.NoError(t, validateFilePermissions(cfg, "", false, false, &ValidationResult{}), "explicit: a 0600 byo pair passes")

	// No TLS listener: the byo pair is not served and not audited.
	cfg, _, _ = byoFilePermConfig(t, 0o644, 0o644)
	cfg.Server.HTTP.TLS.Enabled = false
	require.NoError(t, validateFilePermissions(cfg, "", false, false, &ValidationResult{}))
}

// A byo path with ".." is refused before it reaches FixFilePerms, like the listener paths.
func TestValidateFilePermissions_BYOPathTraversalRejected(t *testing.T) {
	cfg, _, _ := byoFilePermConfig(t, 0o600, 0o600)
	cfg.Server.Certificates.BYO.KeyFile = "sub/../../outside.key"
	err := validateFilePermissions(cfg, "", false, false, &ValidationResult{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "..")
}
