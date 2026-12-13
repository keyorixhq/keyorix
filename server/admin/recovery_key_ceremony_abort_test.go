package admin

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// fakeTerminalOut is a command output that says it is a terminal.
type fakeTerminalOut struct{ bytes.Buffer }

func (*fakeTerminalOut) IsTerminal() bool { return true }

// ceremonyEnv is an initialised SQLite install whose recovery key is oldKey
// (generation 1), with stdin pinned to a terminal.
type ceremonyEnv struct {
	cfg    *config.Config
	oldKey string
}

func newCeremonyEnv(t *testing.T) *ceremonyEnv {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	origCfg, origRecipient, origOutput, origTTY := configPathFlag, rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput, stdinIsTerminal
	origFile := rotateRecoveryKeyFile
	t.Cleanup(func() {
		configPathFlag, rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput, stdinIsTerminal = origCfg, origRecipient, origOutput, origTTY
		rotateRecoveryKeyFile = origFile
	})
	rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput, rotateRecoveryKeyFile = "", "", ""
	stdinIsTerminal = func() bool { return true }
	// Outside a container unless a test says otherwise, also when CI runs in one.
	setInContainer(t, false)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	dir := t.TempDir()
	chdirTest(t, dir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	require.NoError(t, encryption.NewService(encCfg, dir).Initialize("test-passphrase-1234"))
	configPathFlag = writeBackupRestoreTestConfig(t, dir, filepath.Join(dir, "keyorix.db"))
	cfg, err := loadConfig()
	require.NoError(t, err)
	store, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	return &ceremonyEnv{cfg: cfg, oldKey: seedRecoveryKey(t, context.Background(), store)}
}

func (e *ceremonyEnv) record(t *testing.T) *models.RecoveryKeyRecord {
	t.Helper()
	var rec *models.RecoveryKeyRecord
	require.NoError(t, withUsableStorage(e.cfg, func(store corestorage.Storage) error {
		r, found, err := store.GetRecoveryKeyRecord(context.Background())
		require.True(t, found)
		rec = r
		return err
	}))
	return rec
}

// requireUnchanged asserts the stored record is still generation 1 of oldKey,
// so the old key still verifies.
func (e *ceremonyEnv) requireUnchanged(t *testing.T) {
	t.Helper()
	rec := e.record(t)
	assert.Equal(t, 1, rec.KeyVersion, "the key generation moved")
	assert.True(t, recoverykey.Verify(e.oldKey, rec.KeyHash), "the old recovery key no longer verifies")
}

// rotateOnFakeTerminal runs `admin recovery-key rotate` with input typed on a
// (fake) terminal and returns what it wrote and its error.
func rotateOnFakeTerminal(t *testing.T, input string) (string, error) {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader(input))
	out := &fakeTerminalOut{}
	cmd.SetOut(out)
	var err error
	_, _ = captureStdout(t, func() error { err = runRotateRecoveryKey(cmd, nil); return nil })
	return out.String(), err
}

func exitCodeOf(err error) int {
	if ece, ok := errors.AsType[*exitCodeError](err); ok {
		return ece.code
	}
	if err != nil {
		return 1
	}
	return 0
}

// The wrong answers use symbols outside the key alphabet, so they can never match.
//
// Every way the ceremony can end before the typed check passes leaves the
// stored recovery key as it was, and deletes the sheets written in the run.
// Red on main: rotate wrote the new verifier before the operator confirmed anything.
func TestRotateCeremony_AbortBeforeCheck_StoresNothing(t *testing.T) {
	cases := []struct {
		name, input string // %SHEET% is replaced with a sheet path outside the data directories
		wantOut     string
		saved       bool
	}{
		{name: "end of input at the menu", input: "", wantOut: "Stopped: nothing was changed"},
		{name: "unknown choice then end of input", input: "x\n", wantOut: "Type s, q or c."},
		{name: "end of input at the save prompt", input: "s\n", wantOut: "Stopped: nothing was changed"},
		{name: "end of input after the QR code", input: "q\n", wantOut: "Stopped: nothing was changed"},
		{name: "end of input at the check", input: "c\n", wantOut: "Stopped: nothing was changed"},
		{name: "end of input after one wrong group", input: "c\n11111\n", wantOut: "2 tries left."},
		{name: "three wrong groups", input: "c\n11111\n00000\nIIIII\n", wantOut: "Not confirmed. Nothing was changed"},
		{name: "three wrong groups after a saved sheet", input: "s\n%SHEET%\nc\n11111\n00000\nIIIII\n", wantOut: "Not confirmed. Nothing was changed", saved: true},
		{name: "end of input after a saved sheet", input: "s\n%SHEET%\n", wantOut: "Stopped: nothing was changed", saved: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			sheetDir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			sheet := filepath.Join(sheetDir, "sheet.txt")
			out, err := rotateOnFakeTerminal(t, strings.ReplaceAll(tc.input, "%SHEET%", sheet))
			env.requireUnchanged(t)
			require.Error(t, err, "an unconfirmed ceremony must fail")
			assert.Equal(t, 1, exitCodeOf(err))
			assert.Contains(t, out, tc.wantOut)
			if tc.saved {
				assert.Contains(t, out, "Saved "+sheet)
				assert.Contains(t, out, "Deleted "+sheet)
			}
			_, statErr := os.Stat(sheet)
			assert.True(t, os.IsNotExist(statErr), "the sheet of an unconfirmed key was left behind")
		})
	}
}
