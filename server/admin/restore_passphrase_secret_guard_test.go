package admin

// SECRET-LOG-GUARDS-1 (claim C56): `admin restore` given a wrong or unreadable master
// passphrase must not put the passphrase into the returned error, stdout, or any log
// line (std log or the slog default handler). The fixture is the real v0.95.3
// archive the other restore tests use; the sentinel is the passphrase of the failing
// run.

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/crypto"
)

const restoreGuardSentinel = "SENTINEL-master-pp-7c41e9a2-must-never-be-logged"

func TestAdminRestore_FailurePathsNeverCarryThePassphrase(t *testing.T) {
	localStorage := func(dir string) string {
		return fmt.Sprintf("  type: local\n  database:\n    path: %s\n", filepath.Join(dir, "secrets.db"))
	}

	rows := []struct {
		name string
		run  func(t *testing.T) (stdout string, err error)
	}{
		{"recover with the wrong passphrase", func(t *testing.T) (string, error) {
			setupV0953ArchiveRestore(t, localStorage)
			t.Setenv("KEYORIX_MASTER_PASSWORD", v0953FixturePassphrase)
			orig := restoreStepHook
			t.Cleanup(func() { restoreStepHook = orig })
			restoreStepHook = func(step string) error {
				if step == "installed-1" {
					return errors.New("injected failure after the commit")
				}
				return nil
			}
			_, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			require.Error(t, err, "the setup run must stop at the injected failure")
			restoreStepHook = orig

			restoreRecover = true
			t.Cleanup(func() { restoreRecover = false })
			t.Setenv("KEYORIX_MASTER_PASSWORD", restoreGuardSentinel)
			return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
		}},
		{"passphrase file readable by everyone", func(t *testing.T) (string, error) {
			setupV0953ArchiveRestore(t, localStorage)
			t.Setenv("KEYORIX_MASTER_PASSWORD", "")
			p := filepath.Join(t.TempDir(), "pp")
			require.NoError(t, os.WriteFile(p, []byte(restoreGuardSentinel), 0o644))
			require.NoError(t, os.Chmod(p, 0o644))
			old := restorePassphraseSource
			t.Cleanup(func() { restorePassphraseSource = old })
			restorePassphraseSource = crypto.PassphraseSource{FilePath: p}
			return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
		}},
		{"environment variable and its _FILE both set", func(t *testing.T) (string, error) {
			setupV0953ArchiveRestore(t, localStorage)
			p := filepath.Join(t.TempDir(), "pp")
			require.NoError(t, os.WriteFile(p, []byte(restoreGuardSentinel), 0o600))
			t.Setenv("KEYORIX_MASTER_PASSWORD", restoreGuardSentinel)
			t.Setenv("KEYORIX_MASTER_PASSWORD_FILE", p)
			return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
		}},
	}

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			var logs bytes.Buffer
			prevW, prevF, prevL := log.Writer(), log.Flags(), slog.Default()
			log.SetOutput(&logs)
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() {
				slog.SetDefault(prevL)
				log.SetOutput(prevW)
				log.SetFlags(prevF)
			})

			stdout, err := row.run(t)
			require.Error(t, err, "the row must be a failure path; output:\n%s", stdout)
			require.NotContains(t, err.Error(), restoreGuardSentinel, "returned error carries the passphrase")
			require.NotContains(t, stdout, restoreGuardSentinel, "stdout carries the passphrase")
			require.NotContains(t, logs.String(), restoreGuardSentinel, "log output carries the passphrase")
		})
	}
}
