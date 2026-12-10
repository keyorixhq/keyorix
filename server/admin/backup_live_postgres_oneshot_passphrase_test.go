package admin

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// PILOT-RUN-TAILS-1 item 4 (#5315): on the live-Postgres path `admin backup`
// unwraps the key twice (the plain attempt that finds dek.lock held, then the
// staged copy). A one-shot source (an fd or a pipe, drained by its first read)
// failed the second read. The passphrase is now resolved once. Gated on
// KEYORIX_TEST_PG_DSN through pgLiveSource.
func TestAdminBackup_Postgres_LiveServer_OneShotPassphraseSource(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "") // only the fd may supply it

	cfg, enc, _, srcDir := pgLiveSource(t)
	simulateLiveServer(t, cfg, enc, srcDir)

	r, w, err := os.Pipe()
	require.NoError(t, err)
	_, err = w.WriteString(liveTestPassphrase + "\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	fd, err := syscall.Dup(int(r.Fd())) // reading the fd closes it
	require.NoError(t, err)
	require.NoError(t, r.Close())

	old := backupPassphraseSource
	t.Cleanup(func() { backupPassphraseSource = old })
	backupPassphraseSource = crypto.PassphraseSource{FD: fd, FDSet: true}

	archivePath := filepath.Join(t.TempDir(), "live.tar.gz")
	backupOutput = archivePath
	backupExclusive = false
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "a one-shot passphrase source must serve the whole live backup; output was:\n%s", out)
	require.Contains(t, out, "taking a live backup")
	_, statErr := os.Stat(archivePath)
	require.NoError(t, statErr)
}
