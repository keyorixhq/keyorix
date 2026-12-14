// restore_file_uri_witness_test.go: with storage.database.path written as an
// absolute "file:" URI, the rollback-protection witness the admin audit
// commands keep (verify-audit, accept-loss, the same place the server writes)
// must be the one `admin restore` reads, so an older archive is refused
// without --allow-rollback (REVFIX-5577-1, F2). Before, the witness went to
// "<cwd>/file:<dir>/.audit-highwater-witness", restore found none and restored
// the older archive.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.
package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

func TestAdminRestore_LoadedFileURIRefusesRollbackPastTheWitness(t *testing.T) {
	for name, spell := range map[string]func(abs string) string{
		"file:":            func(abs string) string { return "file:" + abs },
		"file://":          func(abs string) string { return "file://" + abs },
		"file://localhost": func(abs string) string { return "file://localhost" + abs },
		"fragment":         func(abs string) string { return "file:" + abs + "#frag" },
	} {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			archive, hw := seedRollbackTestArchive(t, t.TempDir(), 10)

			t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
			dstDir := t.TempDir()
			chdirTest(t, dstDir)
			dbPath := filepath.Join(dstDir, "secrets.db")
			configPathFlag = writeQuotedPathConfig(t, dstDir, spell(dbPath))
			cfg, err := loadConfig()
			require.NoError(t, err)

			// The host has certified 90 more events since the archive: the witness is
			// written where the admin audit commands put it for this config.
			witness := verifyAuditWitnessPath(cfg)
			assert.Equal(t, auditverify.WitnessPath(dbPath), witness, "the witness must sit beside the file the server opens")
			hostCP := &auditverify.Checkpoint{ChainedEvents: hw + 90, HeadID: 5, HeadHash: "bb", KeyVersion: "v1"}
			_, err = auditverify.WriteWitnessIfHigher(witness, auditverify.EncodeHighWater(hostCP, "sig"))
			require.NoError(t, err)

			restoreInput = archive
			restoreOverwriteExisting = false
			restoreAllowRollback = false
			restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0
			err = runAdminRestore(nil, nil)
			require.Error(t, err, "an older archive must not be restored without --allow-rollback")
			require.Contains(t, err.Error(), "90 event(s) BEHIND")
			_, statErr := os.Stat(dbPath)
			require.True(t, os.IsNotExist(statErr), "a refused restore must not have written the database file")
		})
	}
}
