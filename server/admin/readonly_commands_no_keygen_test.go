package admin

// readonly_commands_no_keygen_test.go: F2 of the keys audit. Every admin command
// that only reads the keys refuses, with a message naming the missing file, when
// a key file the configuration requires is not on disk, and creates nothing.
// Before the fix `admin backup`, `admin audit export-checkpoint-key` (and the
// other unlockEncryptionService callers) ran Service.Initialize on an empty key
// directory, which generated a salt, a DEK and a lock file; `encryption status`,
// `validate`, `rotate --dry-run` and `key-secret export` checked the DEK only, so
// with the salt missing Initialize wrote a new one.
//
// Not t.Parallel(): package convention (chdirTest changes the process cwd).

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// readOnlyKeyCommands is every admin command that opens the existing keys and
// must never create one: args after "admin" (the --config flag is appended).
var readOnlyKeyCommands = []struct {
	name string
	args []string
}{
	{"diagnose", []string{"diagnose"}},
	{"backup", []string{"backup", "--output", "out.tar.gz"}},
	{"audit export-checkpoint-key", []string{"audit", "export-checkpoint-key", "--output", "ckpt.key"}},
	{"encryption status", []string{"encryption", "status"}},
	{"encryption validate", []string{"encryption", "validate"}},
	{"encryption rotate --dry-run", []string{"encryption", "rotate", "--dry-run"}},
	{"encryption key-secret export", []string{"encryption", "key-secret", "export", "--name", "keys", "--out", "keys.yaml"}},
	{"encryption auth-encryption status", []string{"encryption", "auth-encryption", "status"}},
	{"encryption auth-encryption validate", []string{"encryption", "auth-encryption", "validate"}},
}

// resetReadOnlyCommandFlags restores the package-level flag variables these
// commands set, so one run's flags do not leak into the next test.
func resetReadOnlyCommandFlags(t *testing.T) {
	t.Helper()
	resetBackupRestoreFlags(t)
	oldDry, oldCkpt := encRotateDryRun, exportCheckpointKeyOutput
	oldName, oldNS, oldOut := keySecretName, keySecretNamespace, keySecretOut
	t.Cleanup(func() {
		encRotateDryRun, exportCheckpointKeyOutput = oldDry, oldCkpt
		keySecretName, keySecretNamespace, keySecretOut = oldName, oldNS, oldOut
	})
}

func TestReadOnlyAdminCommands_EmptyOrPartialKeyDir_RefuseAndCreateNothing(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)

	// A real wrapped DEK, for the "salt missing" state: the old DEK-only check
	// passed on it and Initialize then generated a salt.
	keySrc := t.TempDir()
	require.NoError(t, encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, keySrc).
		Initialize(keyLockTestPassphrase))
	realDEK, err := os.ReadFile(filepath.Join(keySrc, "dek.key"))
	require.NoError(t, err)

	states := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"empty data dir", func(*testing.T) {}},
		{"DEK present, salt missing", func(t *testing.T) { require.NoError(t, os.WriteFile("dek.key", realDEK, 0o600)) }},
	}
	for _, st := range states {
		for _, c := range readOnlyKeyCommands {
			t.Run(st.name+"/"+c.name, func(t *testing.T) {
				resetReadOnlyCommandFlags(t)
				dir := t.TempDir()
				chdirTest(t, dir)
				// The config beside the keys (relative key paths resolve against
				// its directory, #4249); the database elsewhere, since some commands
				// open it first and SQLite creates the file.
				cfgPath := writeBackupRestoreTestConfig(t, dir, filepath.Join(t.TempDir(), "secrets.db"))
				st.setup(t)
				before := dirEntries(t, dir)

				var code int
				stderr := captureStderr(t, func() {
					_, _ = captureStdout(t, func() error {
						code = Execute(append(append([]string{}, c.args...), "--config", cfgPath))
						return nil
					})
				})
				require.Equal(t, before, dirEntries(t, dir),
					"a read-only command must not create a salt, DEK, lock or any other file in the key directory")
				require.NotZero(t, code, "a read-only command must refuse a missing key file; stderr:\n%s", stderr)
				// key-secret export already read the whole set first ("needs the
				// complete key set"); every other command now says it does not create keys.
				require.Regexp(t, `(does|do) not exist|no such file|no wrapped DEK at`, stderr, "the refusal must name the missing key file")
				require.Regexp(t, `does not create|needs the complete key set`, stderr, "the refusal must say why nothing is generated")
			})
		}
	}
}
