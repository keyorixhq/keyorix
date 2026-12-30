package admin

// ADMIN-KEYWRITERS-1: the restore-journal refusal cleanupOldKeys takes again
// once both locks are held. `admin restore` writes its journal under the
// exclusive database lock, so a restore that starts after the pre-lock
// refusal and before this command's lock leaves a journal only the second
// check sees. TestServerAdminKeyWriters_ReachRestoreJournalRefusal
// (internal/encryptionops) cannot tell the two checks apart: the pre-lock one
// comes first in source order, so removing the locked one keeps the guard
// green. This test fails then.
//
// Not t.Parallel(): package-level cobra flag vars, the hook and chdir.

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
)

func TestCleanupOldKeys_JournalAppearingBeforeTheLocksRemovesNothing(t *testing.T) {
	for _, confirm := range []bool{false, true} {
		t.Run(fmt.Sprintf("confirm=%v", confirm), func(t *testing.T) {
			oldFile := rotatedWithLeftovers(t)
			before := filesIn(t)
			cfg, err := loadConfig()
			require.NoError(t, err)
			journal, err := restorejournal.Path(cfg)
			require.NoError(t, err)
			require.NotEmpty(t, journal)
			require.NoFileExists(t, journal, "the pre-lock refusal must pass, so only the locked one can refuse")

			old := encCleanupOldKeysOldSource
			encCleanupOldKeysOldSource = crypto.PassphraseSource{FilePath: oldFile}
			oldHook := cleanupOldKeysLockedHook
			hookRan := false
			cleanupOldKeysLockedHook = func() {
				hookRan = true
				require.NoError(t, os.WriteFile(journal, []byte(`{}`), 0o600))
			}
			t.Cleanup(func() {
				encCleanupOldKeysOldSource = old
				cleanupOldKeysLockedHook = oldHook
			})

			var runErr error
			out, _ := captureStdout(t, func() error { runErr = cleanupOldKeys(cfg, confirm); return nil })
			require.True(t, hookRan, "the run must reach the point where both locks are held")
			require.ErrorContains(t, runErr, cleanupOldKeysCmdName+" refused, nothing was removed")
			require.ErrorContains(t, runErr, "admin restore --recover")
			require.NotContains(t, out, "shredded ")
			requireFilesUnchanged(t, before, "journal written under the locks")
			for _, name := range cleanupPlanted {
				require.FileExists(t, name, "a leftover copy must survive the refusal")
			}
			require.Len(t, auditEventsNamed(t, cleanupOldKeysRefusedEventType), 1, "the locked refusal is recorded")
			require.Empty(t, auditEventsNamed(t, cleanupOldKeysEventType), "no cleanup is recorded")
		})
	}
}
