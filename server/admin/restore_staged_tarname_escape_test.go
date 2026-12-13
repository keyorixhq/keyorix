// restore_staged_tarname_escape_test.go: the restore readers of staged
// archive entries (the key files staged for the KEK unwrap, the archive's
// audit head, the seal records) refuse a
// manifest TarName that names a file outside the staging directory (#5333),
// even though ExtractArchive refuses such an entry first. A planted file at
// the escaped location must not be read. The rotation protocol marker reader
// is pinned in restore_staged_marker_tarname_test.go.
package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
)

func TestRestoreStagedReaders_RefuseTarNameOutsideStagingDir(t *testing.T) {
	root := t.TempDir()
	stagingDir := filepath.Join(root, "s", "staging")
	require.NoError(t, os.MkdirAll(stagingDir, 0o700))
	for _, name := range []string{"../x", "a/../../x", filepath.Join(root, "abs-x")} {
		t.Run(name, func(t *testing.T) {
			target := name
			if !filepath.IsAbs(name) {
				target = filepath.Join(stagingDir, name)
			}
			// A file that parses for every reader below: an audit row with an
			// id and a system_metadata row.
			require.NoError(t, os.WriteFile(target, []byte(`{"ID":4242,"Key":"dek.rotation_protocol","Value":"1"}`+"\n"), 0o600))
			m := backupfmt.Manifest{Tables: []backupfmt.TableEntry{
				{Name: "audit_events", TarName: name},
				{Name: "system_metadata", TarName: name},
			}}

			head, err := archiveHeadFromStagedAuditEvents(stagingDir, m)
			require.ErrorContains(t, err, "not a safe relative path", "archive head read a file outside the staging dir (head %d)", head)

			_, err = archiveSealRecords(stagingDir, m)
			require.ErrorContains(t, err, "not a safe relative path")

			_, err = archiveHasAuditEvent(stagingDir, m, "admin.backup_created")
			require.ErrorContains(t, err, "not a safe relative path")

			cfg := &config.Config{}
			_, _, err = stageKeyFilesForKEKUnwrap(cfg, stagingDir,
				[]backupfmt.KeyFileEntry{{TarName: name}}, []string{filepath.Join(root, "dek.key")})
			require.ErrorContains(t, err, "not a safe relative path", "the KEK unwrap staged a key file read from outside the staging dir")
		})
	}
}
