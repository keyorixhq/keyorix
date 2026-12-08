package admin

// RESTORE-ANCHOR-SAMEDIR-1 (#5220): --anchor-dir naming a directory restore
// writes into is refused whatever the spelling (ADR-129: nothing is ever
// written to an anchor directory).
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dirNames lists the entries of dir, so a test can see that a refused restore
// left the (anchor) directory as it was. The database's server lock file is
// left out: restore takes it before it reads the anchor directories, whatever
// they are named, so it is not one of the files this refusal exists to stop
// (journal, staged and pre-restore key files, the database).
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		names = append(names, e.Name())
	}
	return names
}

func TestAdminRestore_AnchorDir_SpelledThroughSymlink_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 3)
		e.checkpoint(t)
		archive := e.backup(t)

		link := filepath.Join(t.TempDir(), "anchors-link")
		if err := os.Symlink(e.dstDir, link); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
		before := dirNames(t, e.dstDir)
		setRestoreAnchorDirs(t, link)
		_, err := e.restore(t, archive)
		require.Error(t, err, "the anchor directory is the one restore writes into, spelled through a symlink")
		assert.Contains(t, err.Error(), "restore writes into")
		e.requireNothingRestored(t)
		assert.Equal(t, before, dirNames(t, e.dstDir), "nothing may be written into the anchor directory")
	})
}

func TestAdminRestore_AnchorDir_SpelledWithOtherCase_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 3)
		e.checkpoint(t)
		archive := e.backup(t)

		parent := filepath.Dir(e.dstDir)
		variant := filepath.Join(filepath.Dir(parent), strings.ToUpper(filepath.Base(parent)), filepath.Base(e.dstDir))
		if variant == e.dstDir {
			variant = filepath.Join(filepath.Dir(parent), strings.ToLower(filepath.Base(parent)), filepath.Base(e.dstDir))
		}
		vi, verr := os.Stat(variant)
		di, derr := os.Stat(e.dstDir)
		if verr != nil || derr != nil || !os.SameFile(vi, di) {
			t.Skipf("case-sensitive filesystem: %s and %s are different directories here", variant, e.dstDir)
		}
		before := dirNames(t, e.dstDir)
		setRestoreAnchorDirs(t, variant)
		_, err := e.restore(t, archive)
		require.Error(t, err, "the same directory spelled with another case is still the directory restore writes into")
		assert.Contains(t, err.Error(), "restore writes into")
		e.requireNothingRestored(t)
		assert.Equal(t, before, dirNames(t, e.dstDir), "nothing may be written into the anchor directory")
	})
}

func TestSameDir(t *testing.T) {
	a := t.TempDir()
	b := t.TempDir()
	assert.True(t, sameDir(a, a))
	assert.True(t, sameDir(a, a+string(filepath.Separator)+"."))
	assert.False(t, sameDir(a, b))
	assert.False(t, sameDir(a, filepath.Join(a, "missing")), "a path that cannot be stat'ed is not the same directory")
	assert.False(t, sameDir(filepath.Join(a, "missing"), filepath.Join(b, "missing")))
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(a, link); err == nil {
		assert.True(t, sameDir(a, link))
		assert.False(t, sameDir(b, link))
	}
}
