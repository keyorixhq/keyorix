package admin

// AUTH-ENCRYPTION-JOURNAL-1 (#5306 family): `admin encryption
// clear-stale-salt-pending` checks the interrupted-restore journal again under
// both locks, right before it removes kek.salt.pending. A restore stages the
// archive's salt under that name, so removing it beside the journal would
// destroy what `admin restore --recover` installs.

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/restorejournal"
)

// TestClearStaleSaltPending_RefusesRestoreJournalThatAppearsUnderTheLocks: the
// journal is absent at the command's first check and appears once it holds
// both locks (a restore run with --force beside it). The command refuses with
// the journal's remedy and kek.salt.pending is left byte-identical, also with
// --dry-run. At main it checked the journal only before the passphrase and
// the locks, and removed the file.
func TestClearStaleSaltPending_RefusesRestoreJournalThatAppearsUnderTheLocks(t *testing.T) {
	for _, extra := range [][]string{nil, {"--dry-run"}} {
		t.Run("args "+fmtArgs(extra), func(t *testing.T) {
			planted := staleSaltAfterBoot(t)
			before := keyFilesSnapshot(t, planted)
			saltBefore, err := os.ReadFile(testSaltPending)
			require.NoError(t, err)
			cfg, err := loadConfig()
			require.NoError(t, err)
			journal, err := restorejournal.Path(cfg)
			require.NoError(t, err)
			require.NotEmpty(t, journal)
			require.NoFileExists(t, journal, "precondition: no journal at the first check")

			old := clearStaleSaltLockedHook
			clearStaleSaltLockedHook = func() {
				require.NoError(t, os.WriteFile(journal, []byte(`{}`), 0o600))
			}
			t.Cleanup(func() { clearStaleSaltLockedHook = old })

			code, stdout, stderr := runClearStaleSalt(t, extra...)
			require.NotEqual(t, 0, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			require.Contains(t, stderr, "admin restore --recover")
			require.Contains(t, stderr, "nothing was removed")
			saltAfter, err := os.ReadFile(testSaltPending)
			require.NoError(t, err, "kek.salt.pending was removed beside a restore journal")
			require.True(t, bytes.Equal(saltBefore, saltAfter), "kek.salt.pending changed")
			require.Equal(t, before, keyFilesSnapshot(t, planted))
		})
	}
}

func fmtArgs(a []string) string {
	if len(a) == 0 {
		return "none"
	}
	return a[0]
}
