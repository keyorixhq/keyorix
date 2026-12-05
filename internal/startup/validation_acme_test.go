package startup

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestValidateStartup_ACME_NoListenerFiles: under server.certificates.source
// acme the listeners serve the ACME certificate from memory and have no
// cert_file/key_file, exactly like private-ca. The strict file-permission
// check must not judge the empty paths: it refused every acme config with
// "cannot open . (secret file is not a regular file)" (found by the first
// native run of the server with source acme, ADR-126 PR-11).
func TestValidateStartup_ACME_NoListenerFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file permission modes not enforced on Windows")
	}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "secrets.db")
	require.NoError(t, os.WriteFile(dbPath, []byte("data"), 0o600))
	configPath := filepath.Join(dir, "keyorix.yaml")
	cfg := fmt.Sprintf(`
storage:
  type: local
  database:
    path: %q
  encryption:
    enabled: false

server:
  certificates:
    source: acme
    names: ["demo.keyorix.com"]
  http:
    enabled: true
    port: "443"
    tls:
      enabled: true
  grpc:
    enabled: true
    port: "9090"
    tls:
      enabled: true

security:
  enable_file_permission_check: true
  allow_unsafe_file_permissions: false
`, dbPath)
	require.NoError(t, os.WriteFile(configPath, []byte(cfg), 0o600))

	result, err := ValidateStartup(configPath, false)
	require.NoError(t, err, "acme has no listener files to judge")
	require.True(t, result.PermissionsOK)
}
