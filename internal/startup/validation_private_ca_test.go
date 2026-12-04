package startup

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestValidateStartup_PrivateCA_NoListenerFiles: under server.certificates.source
// private-ca the listeners serve a certificate from memory and have no
// cert_file/key_file. The strict file-permission check must not judge the
// empty paths (filepath.Clean("") is ".", which is not a regular file): with
// enable_file_permission_check on, validation (server start, admin validate)
// used to refuse every private-ca config.
func TestValidateStartup_PrivateCA_NoListenerFiles(t *testing.T) {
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
    source: private-ca
    names: ["localhost"]
  http:
    enabled: true
    port: "8443"
    tls:
      enabled: true
  grpc:
    enabled: false

security:
  enable_file_permission_check: true
  allow_unsafe_file_permissions: false
`, dbPath)
	require.NoError(t, os.WriteFile(configPath, []byte(cfg), 0o600))

	result, err := ValidateStartup(configPath, false)
	require.NoError(t, err, "private-ca has no listener files to judge")
	require.True(t, result.PermissionsOK)
}
