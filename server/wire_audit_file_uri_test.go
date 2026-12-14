// wire_audit_file_uri_test.go: the witness the server writes for a loaded
// absolute "file:" URI database path is the one `admin restore` reads beside
// the resolved file (REVFIX-5577-1, F2).
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

func TestAuditHighWaterWitnessPathFor_LoadedFileURIIsBesideTheOpenedFile(t *testing.T) {
	dataDir := t.TempDir()
	abs := filepath.Join(dataDir, "k.db")
	for _, spelling := range sqlitepath.URISpellings(abs) {
		if file, ok := sqlitepath.DatabaseFile(spelling); !ok || !strings.HasPrefix(spelling, "file:") || file != abs {
			continue
		}
		t.Run(spelling, func(t *testing.T) {
			t.Chdir(t.TempDir())
			configPath := filepath.Join(t.TempDir(), "keyorix.yaml")
			require.NoError(t, os.WriteFile(configPath, []byte("storage:\n  type: sqlite\n  database:\n    path: \""+spelling+"\"\n"), 0600))
			cfg, err := config.Load(configPath)
			require.NoError(t, err)
			require.Equal(t, auditverify.WitnessPath(abs), auditHighWaterWitnessPathFor(cfg.Storage.Database.Path))
		})
	}
}
