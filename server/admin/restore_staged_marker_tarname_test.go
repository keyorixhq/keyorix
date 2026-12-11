// restore_staged_marker_tarname_test.go: the reader of the archive's DEK
// rotation protocol marker (#5295) reads only from inside the staging
// directory (#5333), like the readers in restore_staged_tarname_escape_test.go.
package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// The archive's marker is read only from inside the staging directory
// (#5333): a manifest TarName escaping it is refused, the planted file unread.
func TestStagedSystemMetadataValue_RefusesTarNameOutsideStagingDir(t *testing.T) {
	root := t.TempDir()
	stagingDir := filepath.Join(root, "s", "staging")
	require.NoError(t, os.MkdirAll(stagingDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "s", "x"), []byte(`{"Key":"dek.rotation_protocol","Value":"1"}`+"\n"), 0o600))
	m := backupfmt.Manifest{Tables: []backupfmt.TableEntry{{Name: "system_metadata", TarName: "../x"}}}
	_, found, err := stagedSystemMetadataValue(stagingDir, m, encryption.DEKRotationProtocolKey)
	require.ErrorContains(t, err, "not a safe relative path")
	require.False(t, found)
}
