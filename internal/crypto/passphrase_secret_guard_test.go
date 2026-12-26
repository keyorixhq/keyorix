package crypto

// SECRET-LOG-GUARDS-1 (claim C56): no error and no log line produced by the master
// passphrase resolver carries the passphrase. Each row drives one failure path of
// ResolvePassphrase with a distinctive sentinel as the passphrase (or as the content
// of the file/variable the passphrase was read from) and asserts the sentinel is in
// neither the returned error, nor the prompts written to stderr, nor anything logged
// through the std log package or the slog default handler.
//
// What it does not cover: the success path (the caller owns the returned bytes) and
// callers that wrap the error (their own guards: internal/encryptionops,
// server/boot_encryption_secret_guard_test.go, server/admin).

import (
	"bytes"
	"errors"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const guardSentinel = "SENTINEL-master-pp-7c41e9a2-must-never-be-logged"

// captureGuardLogs routes the std log package and the slog default handler into one
// buffer for the rest of the test. Not safe under t.Parallel (process-global state).
func captureGuardLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevW, prevF, prevL := log.Writer(), log.Flags(), slog.Default()
	log.SetOutput(&buf)
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(prevL)
		log.SetOutput(prevW)
		log.SetFlags(prevF)
	})
	return &buf
}

func writeGuardFile(t *testing.T, mode os.FileMode, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pp")
	require.NoError(t, os.WriteFile(p, []byte(content), mode))
	require.NoError(t, os.Chmod(p, mode)) // the umask may have narrowed it
	return p
}

func TestResolvePassphrase_FailurePathsNeverCarryThePassphrase(t *testing.T) {
	const envName = "KEYORIX_SLG_TEST_PASSPHRASE"

	rows := []struct {
		name string
		// run arranges the failure and returns the source and env var to resolve.
		run func(t *testing.T) (PassphraseSource, string)
	}{
		{"confirm mismatch at the terminal", func(t *testing.T) (PassphraseSource, string) {
			fakeTerminal(t, guardSentinel+"-first", guardSentinel+"-second")
			return PassphraseSource{Stdin: true}.AsNew(), envName
		}},
		{"terminal read fails after typing", func(t *testing.T) (PassphraseSource, string) {
			origIs, origRead := stdinIsTerminal, readTerminalPassword
			stdinIsTerminal = func(int) bool { return true }
			readTerminalPassword = func(int) ([]byte, error) {
				return []byte(guardSentinel), errors.New("terminal read failed")
			}
			t.Cleanup(func() { stdinIsTerminal, readTerminalPassword = origIs, origRead })
			return PassphraseSource{Stdin: true}, envName
		}},
		{"file readable by group", func(t *testing.T) (PassphraseSource, string) {
			return PassphraseSource{FilePath: writeGuardFile(t, 0o640, guardSentinel)}, envName
		}},
		{"file readable by everyone", func(t *testing.T) (PassphraseSource, string) {
			return PassphraseSource{FilePath: writeGuardFile(t, 0o644, guardSentinel)}, envName
		}},
		{"file is a symlink", func(t *testing.T) (PassphraseSource, string) {
			target := writeGuardFile(t, 0o600, guardSentinel)
			link := filepath.Join(t.TempDir(), "link")
			require.NoError(t, os.Symlink(target, link))
			return PassphraseSource{FilePath: link}, envName
		}},
		{"file missing", func(t *testing.T) (PassphraseSource, string) {
			return PassphraseSource{FilePath: filepath.Join(t.TempDir(), "absent")}, envName
		}},
		{"file empty", func(t *testing.T) (PassphraseSource, string) {
			return PassphraseSource{FilePath: writeGuardFile(t, 0o600, "")}, envName
		}},
		{"env _FILE too open", func(t *testing.T) (PassphraseSource, string) {
			t.Setenv(envName+"_FILE", writeGuardFile(t, 0o644, guardSentinel))
			return PassphraseSource{}, envName
		}},
		{"env _FILE missing", func(t *testing.T) (PassphraseSource, string) {
			t.Setenv(envName+"_FILE", filepath.Join(t.TempDir(), "absent"))
			return PassphraseSource{}, envName
		}},
		{"env variable and _FILE both set", func(t *testing.T) (PassphraseSource, string) {
			t.Setenv(envName, guardSentinel)
			t.Setenv(envName+"_FILE", writeGuardFile(t, 0o600, guardSentinel))
			return PassphraseSource{}, envName
		}},
		{"env variable blank", func(t *testing.T) (PassphraseSource, string) {
			t.Setenv(envName, "  \t ")
			return PassphraseSource{}, envName
		}},
	}

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Setenv(envName, "")
			t.Setenv(envName+"_FILE", "")
			logs := captureGuardLogs(t)
			src, env := row.run(t)

			// Anything written to stderr (prompts, the stdin notice) counts as output.
			errPath := filepath.Join(t.TempDir(), "stderr")
			errFile, err := os.Create(errPath)
			require.NoError(t, err)
			origStderr := os.Stderr
			os.Stderr = errFile
			got, resolveErr := ResolvePassphrase(src, env)
			os.Stderr = origStderr
			require.NoError(t, errFile.Close())
			stderr, err := os.ReadFile(errPath)
			require.NoError(t, err)

			require.Error(t, resolveErr, "the row must be a failure path, got %q", got)
			require.Nil(t, got)
			require.False(t, strings.Contains(resolveErr.Error(), guardSentinel), "error carries the passphrase: %v", resolveErr)
			require.NotContains(t, string(stderr), guardSentinel, "stderr carries the passphrase")
			require.NotContains(t, logs.String(), guardSentinel, "log output carries the passphrase")
			require.NotContains(t, src.Describe(env), guardSentinel)
		})
	}
}
