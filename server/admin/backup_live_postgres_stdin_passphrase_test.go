package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// RESTORE-BACKUP-TAILS-2 item 2 (#5315): the --passphrase-stdin spelling of
// TestAdminBackup_Postgres_LiveServer_OneShotPassphraseSource. A piped stdin
// is drained by its first read, so the live-Postgres backup (plain unwrap
// that finds dek.lock held, then the staged unwrap) must read it once. Gated
// on KEYORIX_TEST_PG_DSN through pgLiveSource.
func TestAdminBackup_Postgres_LiveServer_StdinPassphraseSource(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "") // only stdin may supply it

	cfg, enc, _, srcDir := pgLiveSource(t)
	simulateLiveServer(t, cfg, enc, srcDir)

	r, w, err := os.Pipe()
	require.NoError(t, err)
	_, err = w.WriteString(liveTestPassphrase + "\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	oldStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = oldStdin; _ = r.Close() })

	old := backupPassphraseSource
	t.Cleanup(func() { backupPassphraseSource = old })
	backupPassphraseSource = crypto.PassphraseSource{Stdin: true}

	archivePath := filepath.Join(t.TempDir(), "live.tar.gz")
	backupOutput = archivePath
	backupExclusive = false
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "a piped --passphrase-stdin must serve the whole live backup; output was:\n%s", out)
	require.Contains(t, out, "taking a live backup")
	_, statErr := os.Stat(archivePath)
	require.NoError(t, statErr)
}
