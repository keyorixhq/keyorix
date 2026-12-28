package admin

// restore_recover_legacy_journal_test.go: a restore journal this binary writes
// records that the archive's chain was verified before install, so --recover
// rolls forward without walking it again; a journal an older binary wrote
// (no verified_before_install) gets the post-install verify that binary would
// have run. SQLite (the journal handling is backend-neutral). Not t.Parallel():
// package-level cobra flag vars and chdir.

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/restorejournal"
)

func TestAdminRestore_RecoverOfLegacyJournalVerifiesAfterInstall(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "current journal"
		if legacy {
			name = "older binary's journal"
		}
		t.Run(name, func(t *testing.T) {
			f := newOverwriteFixture(t, "sqlite", false)
			runRestoreKilledAt(t, f, "installed-1")

			path := filepath.Join(f.dir, restorejournal.FileName)
			j, found, err := restorejournal.Read(path)
			require.NoError(t, err)
			require.True(t, found)
			require.True(t, j.VerifiedBeforeInstall, "this binary's journal must record the pre-install verify")
			if legacy {
				j.VerifiedBeforeInstall = false
				require.NoError(t, restorejournal.Write(path, j))
			}

			restoreRecover = true
			t.Cleanup(func() { restoreRecover = false })
			out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			require.NoError(t, err, "recover output:\n%s", out)
			require.Contains(t, out, "Rolled forward")
			if legacy {
				require.Contains(t, out, "verify-audit on the restored database: VALID",
					"an older binary's journal never verified before install: --recover must verify after it")
			} else {
				require.NotContains(t, out, "verify-audit on the restored database")
			}
		})
	}
}
