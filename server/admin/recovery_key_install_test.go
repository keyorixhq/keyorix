package admin

// recovery_key_install_test.go: ADR-108 Amendment 1 T7, the recovery-key step
// of `admin init` and `admin migrate`. On a terminal they run the key ceremony
// once the schema exists; without one they create no key and name the rotate
// command that will; --recovery-key-file and --recipient deliver it as rotate
// does; an existing key is never replaced. Pty-free: the terminal is
// fakeTerminalOut plus a pinned stdinIsTerminal.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// installOpts is how one `admin init` or `admin migrate` run is set up.
type installOpts struct {
	stdinTTY  bool
	term      bool                       // the command's output is a (fake) terminal
	input     func(group7 string) string // typed on stdin; group7 is the check group of the pinned key
	container bool                       // in a Kubernetes pod
}

// installRun is what one run did.
type installRun struct {
	code      int
	stdout    string // the process stdout: init's and migrate's own lines
	term      string // what went to the fake terminal
	generated int    // how many recovery keys were generated
}

func (r installRun) all() string { return r.stdout + r.term }

// runInstallCommand runs `admin <args...> --config keyorix.yaml` in dir.
// key is the key a ceremony or delivery in that run generates.
func runInstallCommand(t *testing.T, dir string, o installOpts, args ...string) (key []byte, r installRun) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	chdirTest(t, dir)
	key, group7 := pinCeremonyKey(t)
	pinned := generateRecoveryKeySymbols
	generateRecoveryKeySymbols = func() ([]byte, error) { r.generated++; return pinned() }

	origTTY, origCfg, origType := stdinIsTerminal, configPathFlag, initStorageType
	t.Cleanup(func() {
		stdinIsTerminal, configPathFlag, initStorageType = origTTY, origCfg, origType
		// Cobra keeps flag values between Execute calls. Looked up by name, so
		// this file compiles where the flags do not exist (the red proof).
		for _, c := range []*cobra.Command{initCmd, migrateCmd} {
			for _, name := range []string{"recovery-key-file", "recipient", "output"} {
				if f := c.Flags().Lookup(name); f != nil {
					_ = f.Value.Set("")
					f.Changed = false
				}
			}
		}
		initCmd.SetOut(nil)
		migrateCmd.SetOut(nil)
		initCmd.SetIn(nil)
		migrateCmd.SetIn(nil)
	})
	stdinIsTerminal = func() bool { return o.stdinTTY }
	initStorageType = ""
	setInContainer(t, false)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if o.container {
		t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	}
	in := ""
	if o.input != nil {
		in = o.input(group7)
	}
	initCmd.SetIn(strings.NewReader(in))
	migrateCmd.SetIn(strings.NewReader(in))
	// Set on every run: a test that runs twice must not write to the first
	// run's terminal (the cleanup above runs only when the test ends).
	var out *fakeTerminalOut
	initCmd.SetOut(nil)
	migrateCmd.SetOut(nil)
	if o.term {
		out = &fakeTerminalOut{}
		initCmd.SetOut(out)
		migrateCmd.SetOut(out)
	}
	r.stdout, _ = captureStdout(t, func() error {
		r.code = Execute(append(args, "--config", "keyorix.yaml"))
		return nil
	})
	if out != nil {
		r.term = out.String()
	}
	return key, r
}

// storedRecoveryKey reads the recovery-key record of dir's keyorix.yaml.
func storedRecoveryKey(t *testing.T, dir string) (*models.RecoveryKeyRecord, bool) {
	t.Helper()
	chdirTest(t, dir) // the config's paths are relative to it
	cfg, err := config.Load(filepath.Join(dir, "keyorix.yaml"))
	require.NoError(t, err)
	var rec *models.RecoveryKeyRecord
	var found bool
	require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
		var err error
		rec, found, err = store.GetRecoveryKeyRecord(context.Background())
		return err
	}))
	return rec, found
}

// installDir is a fresh directory for init, or for migrate one with a SQLite
// config and no database yet, the state migrate creates the schema from.
func installDir(t *testing.T, cmd string) string {
	t.Helper()
	dir := t.TempDir()
	if cmd == "migrate" {
		t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
		cfgPath := writeBackupRestoreTestConfig(t, dir, filepath.Join(dir, "keyorix.db"))
		if filepath.Base(cfgPath) != "keyorix.yaml" {
			require.NoError(t, os.Rename(cfgPath, filepath.Join(dir, "keyorix.yaml")))
		}
	}
	return dir
}

func typeGroup(group7 string) string { return "c\n" + group7 + "\n" }

var installCommands = []string{"init", "migrate"}

// On a terminal, init and migrate run the key ceremony once the schema exists
// and store the key only after the typed check. Red on main: neither creates a
// key.
func TestInstallRecoveryKey_Terminal_RunsCeremony(t *testing.T) {
	for _, cmd := range installCommands {
		t.Run(cmd, func(t *testing.T) {
			dir := installDir(t, cmd)
			key, r := runInstallCommand(t, dir, installOpts{stdinTTY: true, term: true, input: typeGroup}, cmd)
			require.Zero(t, r.code, "output:\n%s", r.all())
			rec, found := storedRecoveryKey(t, dir)
			require.True(t, found, "no recovery key was stored:\n%s", r.all())
			assert.Equal(t, 1, rec.KeyVersion)
			assert.True(t, recoverykey.Verify(string(key), rec.KeyHash), "the stored verifier is not the shown key's")
			keyID := recoveryKeyID(recoverykey.HashNormalized(key))
			assert.Contains(t, r.term, "Admin recovery key   key id "+keyID+", generation 1")
			assert.Contains(t, r.term, "Recovery key stored (key id "+keyID+", generation 1).")
			requireKeyNowhere(t, key, r.stdout)
			assert.NotContains(t, r.stdout, "recovery-key rotate'  create", "a stored key is not a next step")
		})
	}
}

// A ceremony that ends without a passed check stores nothing, and the command
// exits non-zero. Red on main: exit 0, and nothing was asked.
func TestInstallRecoveryKey_Terminal_FailedCheckStoresNothing(t *testing.T) {
	for _, cmd := range installCommands {
		t.Run(cmd, func(t *testing.T) {
			dir := installDir(t, cmd)
			_, r := runInstallCommand(t, dir, installOpts{stdinTTY: true, term: true,
				input: func(string) string { return "c\n11111\n22222\n33333\n" }}, cmd)
			assert.Equal(t, 1, r.code, "output:\n%s", r.all())
			assert.Contains(t, r.term, "Not confirmed. Nothing was changed")
			_, found := storedRecoveryKey(t, dir)
			assert.False(t, found, "a key was stored without a passed check")
		})
	}
}

// Without a terminal init and migrate create no key, print none, and name the
// rotate command with the destination flags (in a container, the path rule as
// well). Red on main: the next step named neither flag.
func TestInstallRecoveryKey_NoTerminal_NoKeyAndNextStep(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    installOpts
	}{
		{"stdin and stdout not terminals", installOpts{}},
		{"stdin a terminal, stdout a pipe", installOpts{stdinTTY: true}},
		{"stdin not a terminal, stdout a terminal", installOpts{term: true}},
		{"pod, no terminal", installOpts{container: true}},
	} {
		for _, cmd := range installCommands {
			t.Run(tc.name+"/"+cmd, func(t *testing.T) {
				dir := installDir(t, cmd)
				key, r := runInstallCommand(t, dir, tc.o, cmd)
				require.Zero(t, r.code, "output:\n%s", r.all())
				assert.Zero(t, r.generated, "a key was generated without a terminal")
				_, found := storedRecoveryKey(t, dir)
				assert.False(t, found, "a recovery key was stored without a terminal")
				requireKeyNowhere(t, key, r.all())
				assert.Contains(t, r.stdout, "'keyorix-server admin recovery-key rotate'")
				assert.Contains(t, r.stdout, "add --recovery-key-file <path> (a 0600 file outside the data directory) or --recipient <age1pq1...>.")
				const containerPath = "rotate --recovery-key-file /recovery/<file name>"
				if tc.o.container {
					assert.Contains(t, r.stdout, containerPath)
				} else {
					assert.NotContains(t, r.stdout, containerPath)
				}
			})
		}
	}
}

// --recovery-key-file writes the sheet, then stores the key; stdout carries the
// key id and the path, never the key. Red on main: unknown flag.
func TestInstallRecoveryKey_RecoveryKeyFile(t *testing.T) {
	for _, cmd := range installCommands {
		t.Run(cmd, func(t *testing.T) {
			dir := installDir(t, cmd)
			sheet := sheetPath(t)
			key, r := runInstallCommand(t, dir, installOpts{}, cmd, "--recovery-key-file", sheet)
			require.Zero(t, r.code, "output:\n%s", r.all())
			rec, found := storedRecoveryKey(t, dir)
			require.True(t, found)
			assert.Equal(t, 1, rec.KeyVersion)
			assert.True(t, recoverykey.Verify(keyFromSheet(t, sheet), rec.KeyHash), "the sheet's key does not verify")
			info, err := os.Stat(sheet)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			keyID := recoveryKeyID(rec.KeyHash)
			assert.Contains(t, r.stdout, "Recovery key stored (key id "+keyID+", generation 1). Recovery sheet: "+sheet)
			requireKeyNowhere(t, key, r.all())
			assert.NotContains(t, r.stdout, "recovery-key rotate'  create", "a stored key is not a next step")
		})
	}
}

// --recipient with --output delivers the key age-encrypted, then stores it.
// Red on main: unknown flag.
func TestInstallRecoveryKey_Recipient(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	for _, cmd := range installCommands {
		t.Run(cmd, func(t *testing.T) {
			dir := installDir(t, cmd)
			output := filepath.Join(t.TempDir(), "key.age")
			key, r := runInstallCommand(t, dir, installOpts{}, cmd, "--recipient", id.Recipient().String(), "--output", output)
			require.Zero(t, r.code, "output:\n%s", r.all())
			rec, found := storedRecoveryKey(t, dir)
			require.True(t, found)
			body, err := os.ReadFile(output) // #nosec G304 -- test file
			require.NoError(t, err)
			assert.True(t, recoverykey.Verify(decryptRotateArmor(t, string(body), id), rec.KeyHash), "the encrypted key does not verify")
			requireKeyNowhere(t, key, r.all())
		})
	}
}

// The destination flags are refused together before anything is written or
// generated, with rotate's wording. Red on main: unknown flag.
func TestInstallRecoveryKey_ConflictingFlags_RefusedFirst(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	for _, cmd := range installCommands {
		t.Run(cmd, func(t *testing.T) {
			dir := installDir(t, cmd)
			sheet := sheetPath(t)
			_, r := runInstallCommand(t, dir, installOpts{}, cmd, "--recovery-key-file", sheet, "--recipient", id.Recipient().String())
			assert.Equal(t, 1, r.code)
			assert.Zero(t, r.generated)
			requireGone(t, sheet)
			requireGone(t, filepath.Join(dir, "keyorix.db"))
			if cmd == "init" {
				requireGone(t, filepath.Join(dir, "keyorix.yaml"))
			}
		})
	}
}

// A repeat run with a key present never creates another, with or without a
// terminal or a destination flag, and says which key is there. Red on main: no
// status line.
func TestInstallRecoveryKey_ExistingKey_NeverReplaced(t *testing.T) {
	for _, cmd := range installCommands {
		t.Run(cmd, func(t *testing.T) {
			dir := installDir(t, cmd)
			first := sheetPath(t)
			_, r := runInstallCommand(t, dir, installOpts{}, cmd, "--recovery-key-file", first)
			require.Zero(t, r.code, "output:\n%s", r.all())
			before, found := storedRecoveryKey(t, dir)
			require.True(t, found)
			status := "Recovery key: configured (generation 1, key id " + recoveryKeyID(before.KeyHash) +
				"). To replace it: keyorix-server admin recovery-key rotate"

			for _, o := range []installOpts{{stdinTTY: true, term: true, input: typeGroup}, {}} {
				second := sheetPath(t)
				_, r = runInstallCommand(t, dir, o, cmd, "--recovery-key-file", second)
				require.Zero(t, r.code, "output:\n%s", r.all())
				assert.Zero(t, r.generated, "a repeat run generated a key")
				assert.Contains(t, r.all(), status)
				requireGone(t, second)
				after, _ := storedRecoveryKey(t, dir)
				assert.Equal(t, before.KeyHash, after.KeyHash)
				assert.Equal(t, 1, after.KeyVersion)
			}
		})
	}
}
