package main

// SECRET-LOG-GUARDS-1 (claim C56): a boot that fails on the master passphrase must
// not put the passphrase into the returned error or into any log line (std log or
// the slog default handler). The key directory is created under a baseline
// passphrase; each row then boots with a distinctive sentinel as the wrong,
// conflicting or unreadable passphrase.

import (
	"bytes"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/crypto"
)

const bootGuardSentinel = "SENTINEL-master-pp-7c41e9a2-must-never-be-logged"

func TestInitializeEncryption_FailurePathsNeverCarryThePassphrase(t *testing.T) {
	rows := []struct {
		name string
		// arrange sets the passphrase inputs for the failing boot.
		arrange func(t *testing.T)
	}{
		{"wrong passphrase", func(t *testing.T) {
			t.Setenv("KEYORIX_MASTER_PASSWORD", bootGuardSentinel)
		}},
		{"environment variable and its _FILE both set", func(t *testing.T) {
			t.Setenv("KEYORIX_MASTER_PASSWORD", bootGuardSentinel)
			t.Setenv("KEYORIX_MASTER_PASSWORD_FILE", bootGuardFile(t, 0o600))
		}},
		{"environment _FILE too open", func(t *testing.T) {
			t.Setenv("KEYORIX_MASTER_PASSWORD", "")
			t.Setenv("KEYORIX_MASTER_PASSWORD_FILE", bootGuardFile(t, 0o644))
		}},
		{"--passphrase-file too open", func(t *testing.T) {
			t.Setenv("KEYORIX_MASTER_PASSWORD", "")
			prev := masterPassphraseSource
			masterPassphraseSource = crypto.PassphraseSource{FilePath: bootGuardFile(t, 0o644)}
			t.Cleanup(func() { masterPassphraseSource = prev })
		}},
	}

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			keys := filepath.Join(dir, "keys")
			require.NoError(t, os.MkdirAll(keys, 0o700))
			cfg := kekFenceSQLiteConfig(filepath.Join(dir, "secrets.db"), keys)
			kekFenceMigrate(t, cfg)
			t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceOldPassphrase)
			first, err := initializeEncryption(cfg, nil)
			require.NoError(t, err, "baseline boot")
			first.Shutdown()

			var logs bytes.Buffer
			prevW, prevF, prevL := log.Writer(), log.Flags(), slog.Default()
			log.SetOutput(&logs)
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() {
				slog.SetDefault(prevL)
				log.SetOutput(prevW)
				log.SetFlags(prevF)
			})

			row.arrange(t)
			svc, err := initializeEncryption(cfg, nil)
			if svc != nil {
				svc.Shutdown()
			}
			require.Error(t, err, "the row must be a failure path")
			require.NotContains(t, err.Error(), bootGuardSentinel, "returned error carries the passphrase")
			require.NotContains(t, logs.String(), bootGuardSentinel, "log output carries the passphrase")
		})
	}
}

// bootGuardFile writes the sentinel to a fresh file with the given mode.
func bootGuardFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pp")
	require.NoError(t, os.WriteFile(p, []byte(bootGuardSentinel), mode))
	require.NoError(t, os.Chmod(p, mode))
	return p
}
