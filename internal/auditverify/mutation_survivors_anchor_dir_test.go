package auditverify_test

// MUTATION-SURVIVORS-1: the --anchor-dir notes and reason say what the
// directories held, no more. Kills the gremlins mutants of
// anchor_dir_verify.go:66:16 (boundary and negation of `d.Ignored > 0`),
// :71:9 (`total++` -> `total--`) and :86:9 (boundary and negation of
// `k < len(seals.recs)`), which changed only these texts.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
)

func TestAnchorDir_NotesSayWhatTheDirectoryHeld(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		e.rollbackChain()

		r := e.verifyDirs(fixedCheckpointKey, dir)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "%s", r.Reason)
		notes := strings.Join(r.AnchorDirNotes, "\n")
		require.Contains(t, notes, "newest authenticated anchor", "test premise: an anchor authenticated")
		require.NotContains(t, notes, "ignored", "nothing was ignored")
		require.NotContains(t, notes, "exported under", "every anchor holds all of the trail's seals")

		require.NoError(t, os.WriteFile(filepath.Join(dir, "README.txt"), []byte("not an anchor"), 0o600))
		r = e.verifyDirs(fixedCheckpointKey, dir)
		require.Contains(t, strings.Join(r.AnchorDirNotes, "\n"), ": 1 entr(ies) that are not *.json files ignored")

		other := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(other, "x.json"), []byte("{}"), 0o600))
		r = e.verifyDirs(fixedCheckpointKey, other)
		require.Equal(t, auditverify.VerdictIndeterminate, r.Verdict, "%s", r.Reason)
		require.Contains(t, r.Reason, "none of the 1 file(s) in "+other)
	})
}
