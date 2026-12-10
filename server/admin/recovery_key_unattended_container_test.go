package admin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// #5384: in a container the unattended rotate must apply the ceremony's rule to
// the file it writes the key to, on a terminal or not, before a key is
// generated. Red on main: generation 2 was stored with the sheet (or the
// encrypted key) on the container's own filesystem and the run exited 0.
func TestRotateUnattended_Container_LocalPath_RefusedBeforeAnyKey(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	recipient := id.Recipient().String()

	for _, tc := range []struct {
		name     string
		stdinTTY bool
		set      func(path string)
		relative bool
	}{
		{"recovery-key-file, no terminal", false, func(p string) { rotateRecoveryKeyFile = p }, false},
		{"recovery-key-file, on a terminal", true, func(p string) { rotateRecoveryKeyFile = p }, false},
		{"output with recipient", false, func(p string) { rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput = recipient, p }, false},
		{"recovery-key-file, relative", false, func(p string) { rotateRecoveryKeyFile = p }, true},
		{"output with recipient, relative", false, func(p string) { rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput = recipient, p }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			setInContainer(t, true)
			// Every directory is on the container's own layer.
			pinSheetMount(t, "/nowhere-mounted")
			before := *env.record(t)

			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			target := filepath.Join(dir, "sheet.out")
			if tc.relative {
				target = "sheet.out"
				chdirTest(t, dir)
			}

			key, r := rotateUnattended(t, tc.stdinTTY, nil, func() { tc.set(target) })
			require.Error(t, r.err)
			assert.Equal(t, 1, exitCodeOf(r.err))
			assert.Contains(t, r.err.Error(), "Not saved: ")
			assert.Contains(t, r.err.Error(), containerSheetHint)
			assert.Contains(t, r.err.Error(), "nothing was changed")
			assert.Equal(t, 0, r.generated, "a key was generated before the path was refused")
			requireKeyNowhere(t, key, r.texts()...)

			_, statErr := os.Stat(target)
			assert.True(t, os.IsNotExist(statErr), "%s was written", target)
			// Byte-identical record: no generation 2, nothing rewritten.
			assert.Equal(t, before, *env.record(t))
			env.requireUnchanged(t)
		})
	}
}

// The guard is not a blanket refusal: a path in a directory that outlives the
// container is written, read back and stored, as it was before.
func TestRotateUnattended_Container_MountedPath_Stored(t *testing.T) {
	env := newCeremonyEnv(t)
	setInContainer(t, true)
	sheet := sheetPath(t)
	pinSheetMount(t, filepath.Dir(sheet))

	key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
	require.NoError(t, r.err, "output:\n%s", r.out)
	assert.Equal(t, 1, r.generated)

	rec := env.record(t)
	assert.Equal(t, 2, rec.KeyVersion)
	assert.True(t, recoverykey.Verify(string(key), rec.KeyHash), "the new key does not verify")
	requireSheetHoldsKey(t, sheet, key)
}

// Outside a container the rule does not apply, whatever the directory check says.
func TestRotateUnattended_NotInContainer_PathCheckNotApplied(t *testing.T) {
	env := newCeremonyEnv(t)
	pinSheetMount(t, "/nowhere-mounted")
	sheet := sheetPath(t)

	_, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
	require.NoError(t, r.err, "output:\n%s", r.out)
	assert.Equal(t, 2, env.record(t).KeyVersion)
}

// requireSheetHoldsKey asserts the sheet at path carries key, dashes and line
// breaks aside.
func requireSheetHoldsKey(t *testing.T, path string, key []byte) {
	t.Helper()
	body, err := os.ReadFile(path) // #nosec G304 -- test file
	require.NoError(t, err)
	assert.Contains(t, strings.ToUpper(keyNoise.ReplaceAllString(string(body), "")), string(key))
}
