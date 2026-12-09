package admin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// pinSheetMount makes mounted the only directory a container sheet may go to.
func pinSheetMount(t *testing.T, mounted string) {
	t.Helper()
	orig := sheetDirOutlivesContainer
	t.Cleanup(func() { sheetDirOutlivesContainer = orig })
	sheetDirOutlivesContainer = func(dir string) error {
		if dir == mounted {
			return nil
		}
		return errors.New(dir + " is on the container's own filesystem, which is deleted with the container")
	}
}

// In a container the sheet is the only copy: a path on the container's own
// filesystem is refused, a mounted one is written and read back, and only then
// may the check run, from the sheet. The verifier is still the old one while
// the check is asked, and is the new key's after it passed.
func TestRotateCeremony_Container_SheetOnMountedDir_ThenCheckFromSheet(t *testing.T) {
	env := newCeremonyEnv(t)
	setInContainer(t, true)
	key, group7 := pinCeremonyKey(t)
	wd := t.TempDir()
	chdirTest(t, wd)
	sheet := sheetPath(t)
	pinSheetMount(t, filepath.Dir(sheet))
	layer, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	onLayer := filepath.Join(layer, "sheet.txt")

	var beforeCheck []string
	in := newScriptedInput(t, "s\n"+onLayer+"\ns\n"+sheet+"\nc\n", func() string {
		// Asked for the check group: the sheet is saved, nothing is stored yet.
		rec := env.record(t)
		if rec.KeyVersion != 1 || !recoverykey.Verify(env.oldKey, rec.KeyHash) {
			beforeCheck = append(beforeCheck, "the verifier changed before the check")
		}
		body, err := os.ReadFile(sheet) // #nosec G304 -- test file
		if err != nil || !strings.Contains(string(body), string(key[0:5])+"-"+string(key[5:10])) {
			beforeCheck = append(beforeCheck, "the sheet does not hold the key before the check")
		}
		return "11111\n" + group7 + "\n"
	})
	out := &fakeTerminalOut{}
	_, _ = captureStdout(t, func() error { err = runRecoveryKeyCeremony(context.Background(), env.cfg, in, out); return nil })
	require.NoError(t, err, "output:\n%s", out.String())
	assert.Empty(t, beforeCheck)

	o := out.String()
	requireNoKeyOnScreen(t, o, key)
	assert.Contains(t, o, "Not saved: "+layer+" is on the container's own filesystem, which is deleted with the container. To save it, mount a host directory")
	assert.Contains(t, o, "Saved "+sheet+" (0600). Read it back: matches.")
	assert.Contains(t, o, "Check: type group 7 of the key from the sheet you saved (5 characters): ")
	assert.NotContains(t, o, "\x1b[2J", "nothing to erase: the key was never shown")
	assert.Contains(t, o, "Recovery key stored (key id ")
	requireGone(t, onLayer)

	rec := env.record(t)
	assert.Equal(t, 2, rec.KeyVersion)
	assert.True(t, recoverykey.Verify(string(key), rec.KeyHash), "the new key does not verify")
	assert.False(t, recoverykey.Verify(env.oldKey, rec.KeyHash), "the old key still verifies")
	_, err = os.Stat(sheet)
	require.NoError(t, err, "the sheet of a stored key must stay")
	entries, err := os.ReadDir(wd)
	require.NoError(t, err)
	assert.Empty(t, entries, "the ceremony wrote into the container's working directory")
}

// A pod counts as a container for the ceremony, while the held-lock hint keeps
// leaving pods out (a compose command would be wrong there).
func TestCeremonyInContainer_CountsKubernetesPods(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	setInContainer(t, false)
	assert.False(t, ceremonyInContainer())
	setInContainer(t, true)
	assert.True(t, ceremonyInContainer())

	setInContainer(t, false)
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	assert.True(t, ceremonyInContainer())
}

func TestRunningInContainer_PodIsNotACompose(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	assert.False(t, runningInContainer(), "the compose hint must stay out of a pod")
}

// The real check: "/" is on its own device, so it is refused; a directory
// that does not exist is refused too (fail closed).
func TestContainerSheetDirCheck_RefusesRootFilesystemAndMissingDir(t *testing.T) {
	err := containerSheetDirCheck("/")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "/ is on the container's own filesystem")
	require.Error(t, containerSheetDirCheck(filepath.Join(t.TempDir(), "missing")))
}

func TestContainerSheetPathAllowed_Cases(t *testing.T) {
	pinSheetMount(t, "/nowhere-mounted")
	for _, tc := range []struct{ path, want string }{
		{"", "no path given"},
		{"sheet.txt", "sheet.txt is relative"},
		{"./x/sheet.txt", "./x/sheet.txt is relative"},
		{filepath.Join(t.TempDir(), "nodir", "sheet.txt"), "directory "},
		{filepath.Join(t.TempDir(), "sheet.txt"), "deleted with the container"},
	} {
		err := containerSheetPathAllowed(tc.path)
		require.Error(t, err, tc.path)
		assert.Contains(t, err.Error(), tc.want, tc.path)
	}
}
