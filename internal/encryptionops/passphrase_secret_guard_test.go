package encryptionops

// SECRET-LOG-GUARDS-1 (claim C56): a failed master-passphrase operation must not put
// the passphrase into the returned error, stdout, stderr or any log line (std log or
// the slog default handler). Each row bootstraps a real key directory under a
// baseline passphrase, then runs one command with a distinctive sentinel as the wrong
// (or conflicting, or unreadable) passphrase and checks every output channel.
//
// Not covered here: the success path, and the terminal confirm mismatch (needs the
// crypto package seams: internal/crypto/passphrase_secret_guard_test.go).

import (
	"bytes"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/crypto"
)

const (
	guardSentinel    = "SENTINEL-master-pp-7c41e9a2-must-never-be-logged"
	guardSentinelNew = "SENTINEL-new-pp-b5d03f68-must-never-be-logged"
)

// runGuarded runs fn with stdout, stderr, the std log package and the slog default
// handler all captured, and returns what they received joined, plus fn's error.
// Not safe under t.Parallel (process-global state).
func runGuarded(t *testing.T, fn func() error) (output string, err error) {
	t.Helper()
	var logs bytes.Buffer
	prevW, prevF, prevL := log.Writer(), log.Flags(), slog.Default()
	log.SetOutput(&logs)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer func() {
		slog.SetDefault(prevL)
		log.SetOutput(prevW)
		log.SetFlags(prevF)
	}()

	r, w, perr := os.Pipe()
	if perr != nil {
		t.Fatalf("os.Pipe: %v", perr)
	}
	prevErr := os.Stderr
	os.Stderr = w
	stdout, err := captureOutput(t, fn)
	os.Stderr = prevErr
	_ = w.Close()
	stderr, _ := io.ReadAll(r)
	_ = r.Close()
	return stdout + "\n" + string(stderr) + "\n" + logs.String(), err
}

// bootstrapGuardKeys creates the key files and a migrated database in the current
// (chdir'd) directory under the baseline passphrase.
func bootstrapGuardKeys(t *testing.T) {
	t.Helper()
	setPassphraseEnv(t, testBaselinePassphrase)
	if err := InitWithConfig(testConfig(true), zeroPassSrc()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	closeTestDB(migrateEncOpsTables(t, testDBFile))
}

func TestMasterPassphrase_FailurePathsNeverCarryThePassphrase(t *testing.T) {
	looseFile := func(t *testing.T, content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "pp")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	rows := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{"validate with the wrong passphrase", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, guardSentinel)
			return ValidateWithConfig(testConfig(true), zeroPassSrc())
		}},
		{"auth status with the wrong passphrase", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, guardSentinel)
			return AuthStatusWithConfig(testConfig(true), zeroPassSrc())
		}},
		{"auth enable with the wrong passphrase", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, guardSentinel)
			return EnableAuthEncryptionWithConfig(testConfig(true), false, zeroPassSrc())
		}},
		{"rotate-dek with the wrong passphrase", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, guardSentinel)
			return RotateWithConfig(testConfig(true), true, false, zeroPassSrc())
		}},
		{"rotate-kek with the wrong old passphrase", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, guardSentinel)
			setNewPassphraseEnv(t, guardSentinelNew)
			return RotateKEKWithConfig(testConfig(true), true, zeroPassSrc(), zeroPassSrc())
		}},
		{"rotate-kek with the new passphrase equal to the old", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, guardSentinel)
			setNewPassphraseEnv(t, guardSentinel)
			return RotateKEKWithConfig(testConfig(true), true, zeroPassSrc(), zeroPassSrc())
		}},
		{"rotate-kek with a group-readable new-passphrase file", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			return RotateKEKWithConfig(testConfig(true), true, zeroPassSrc(),
				crypto.PassphraseSource{FilePath: looseFile(t, guardSentinelNew)})
		}},
		{"environment variable and its _FILE both set", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, guardSentinel)
			t.Setenv(MasterPassphraseEnvVar+"_FILE", looseFile(t, guardSentinel))
			return ValidateWithConfig(testConfig(true), zeroPassSrc())
		}},
		{"environment _FILE too open", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			setPassphraseEnv(t, "")
			t.Setenv(MasterPassphraseEnvVar+"_FILE", looseFile(t, guardSentinel))
			return ValidateWithConfig(testConfig(true), zeroPassSrc())
		}},
		{"--passphrase-file too open", func(t *testing.T) error {
			bootstrapGuardKeys(t)
			return ValidateWithConfig(testConfig(true), crypto.PassphraseSource{FilePath: looseFile(t, guardSentinel)})
		}},
	}

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			chdirTemp(t)
			var err error
			output, runErr := runGuarded(t, func() error {
				err = row.run(t)
				return err
			})
			_ = runErr
			if err == nil {
				t.Fatal("the row must be a failure path, got no error")
			}
			if strings.Contains(err.Error(), guardSentinel) || strings.Contains(err.Error(), guardSentinelNew) {
				t.Fatalf("returned error carries a passphrase: %v", err)
			}
			if strings.Contains(output, guardSentinel) || strings.Contains(output, guardSentinelNew) {
				t.Fatalf("stdout/stderr/log output carries a passphrase:\n%s", output)
			}
		})
	}
}
