package admin

// ADMIN-ORDER-TAILS-1 item 2: an admin command that reads its master passphrase
// from a stream (--passphrase-stdin) reads it BEFORE it takes the exclusive
// database lock. A prompt or a pipe that has not reached EOF used to wait while
// the command held that lock, so a server could not start until somebody typed
// the passphrase (ROTATE-KEK-HANG-INVESTIGATE-1). Each case runs the real
// command with stdin a pipe the test holds open, checks that the command has
// not taken the lock and that the real lock can be taken while it waits, then
// writes the passphrase and checks the command takes the lock afterwards.
//
// Not t.Parallel(): package-level cobra flag vars, os.Stdin and chdir.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/serverguard"
)

// passphraseWaitWindow is how long each case lets a command run with stdin held
// open before it checks the lock. With the fix the command cannot reach the lock
// before the test writes stdin, whatever the window; before it, the lock was the
// command's first step after loading the config.
const passphraseWaitWindow = 2 * time.Second

func TestAdminCommands_ReadStdinPassphraseBeforeDatabaseLock(t *testing.T) {
	stdin := func() crypto.PassphraseSource { return crypto.PassphraseSource{Stdin: true} }
	cases := []struct {
		name string
		run  func(t *testing.T, dir string) error
	}{
		{"encryption rotate-kek", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &encRotateKEKConfirm, true)
			t.Setenv(encryptionops.NewMasterPassphraseEnvVar, "passphrase-before-lock-new")
			return runEncRotateKEK(encRotateKEKCmd, nil)
		}},
		{"encryption clear-stale-salt", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			_, err = clearStaleSaltPending(cfg, false)
			return err
		}},
		{"tls (step-up)", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &tlsPassphraseSource, stdin())
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			a, err := openTLSAdmin(cfg)
			if err == nil {
				a.Close()
			}
			return err
		}},
		{"diagnose", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &diagnosePassphraseSource, stdin())
			return runAdminDiagnose(diagnoseCmd, nil)
		}},
		{"audit export-checkpoint-key", func(t *testing.T, dir string) error {
			setPassphraseSource(t, &exportCheckpointKeyPassphrase, stdin())
			old := exportCheckpointKeyOutput
			t.Cleanup(func() { exportCheckpointKeyOutput = old })
			exportCheckpointKeyOutput = filepath.Join(dir, "checkpoint.key")
			return runExportCheckpointKey(exportCheckpointKeyCmd, nil)
		}},
		{"audit accept-loss", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &acceptLossPassphrase, stdin())
			oldOp, oldReason, oldEvidence := acceptLossOperator, acceptLossReason, acceptLossEvidence
			t.Cleanup(func() { acceptLossOperator, acceptLossReason, acceptLossEvidence = oldOp, oldReason, oldEvidence })
			acceptLossOperator, acceptLossReason = "ops", "INC-1 passphrase before lock"
			acceptLossEvidence = strings.Repeat("ab", 32)
			return runAcceptLoss(acceptLossCmd, nil)
		}},
		{"restore", func(t *testing.T, dir string) error {
			setPassphraseSource(t, &restorePassphraseSource, stdin())
			old := restoreInput
			t.Cleanup(func() { restoreInput = old })
			restoreInput = filepath.Join(dir, "missing-backup.tar.gz")
			return runAdminRestore(restoreCmd, nil)
		}},
		// ADMIN-ORDER-TAILS-2: the encryption key commands.
		{"encryption init", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			return runEncInit(encInitCmd, nil)
		}},
		{"encryption rotate", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &encRotateConfirm, true)
			setBoolFlag(t, &encRotateDryRun, false)
			return runEncRotate(encRotateCmd, nil)
		}},
		{"encryption rotate --dry-run", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &encRotateConfirm, false)
			setBoolFlag(t, &encRotateDryRun, true)
			return runEncRotate(encRotateCmd, nil)
		}},
		{"encryption upgrade-aad", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &encUpgradeAADDryRun, false)
			return runEncUpgradeAAD(encUpgradeAADCmd, nil)
		}},
		{"encryption upgrade-aad --dry-run", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &encUpgradeAADDryRun, true)
			return runEncUpgradeAAD(encUpgradeAADCmd, nil)
		}},
		{"encryption fix-perms", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			return runEncFixPerms(encFixPermsCmd, nil)
		}},
		{"encryption migrate-provider", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setPassphraseSource(t, &encMPNewPassphraseSource, crypto.PassphraseSource{})
			setBoolFlag(t, &encMPConfirm, true)
			old := encMPToType
			t.Cleanup(func() { encMPToType = old })
			encMPToType = "password"
			t.Setenv(encryptionops.NewMasterPassphraseEnvVar, "passphrase-before-lock-new")
			return runEncMigrateProvider(encMigrateProviderCmd, nil)
		}},
		{"encryption auth-encryption enable", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &authEnableForce, false)
			return runAuthEnable(authEnableCmd, nil)
		}},
		{"encryption auth-encryption rotate", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &authRotateConfirm, true)
			return runAuthRotate(authRotateCmd, nil)
		}},
		{"encryption auth-encryption migrate", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &encPassphraseSource, stdin())
			setBoolFlag(t, &authMigrateDryRun, false)
			return runAuthMigrate(authMigrateCmd, nil)
		}},
		{"validate --decrypt-secrets", func(t *testing.T, _ string) error {
			setPassphraseSource(t, &validatePassphraseSource, stdin())
			setBoolFlag(t, &validateDecryptSecrets, true)
			return runAdminValidate(validateCmd, nil)
		}},
		{"backup", func(t *testing.T, dir string) error {
			setPassphraseSource(t, &backupPassphraseSource, stdin())
			old := backupOutput
			t.Cleanup(func() { backupOutput = old })
			backupOutput = filepath.Join(dir, "backup.tar.gz")
			return runAdminBackup(backupCmd, nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			chdirTest(t, dir)
			cfgPath := filepath.Join(dir, "keyorix.yaml")
			require.NoError(t, os.WriteFile(cfgPath, []byte("storage:\n  type: local\n  database:\n    path: "+
				filepath.Join(dir, "keyorix.db")+"\n  encryption:\n    enabled: true\n"), 0o600))
			oldCfgPath, oldForce := configPathFlag, forceFlag
			t.Cleanup(func() { configPathFlag, forceFlag = oldCfgPath, oldForce })
			configPathFlag, forceFlag = cfgPath, false
			t.Setenv(encryptionops.MasterPassphraseEnvVar, "")
			cfg, err := loadConfig()
			require.NoError(t, err)

			locked := watchDatabaseLock(t)
			w := holdStdin(t)
			done := make(chan struct{})
			var runErr error
			go func() { defer close(done); runErr = tc.run(t, dir) }()
			t.Cleanup(func() {
				_ = w.Close()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					t.Error("the command did not return after stdin was closed")
				}
			})

			select {
			case <-locked.taken:
				t.Fatalf("%s took the database lock while it waited for the passphrase on stdin", tc.name)
			case <-done:
				t.Fatalf("%s returned before stdin was written (%v): the case does not reach the passphrase read", tc.name, runErr)
			case <-time.After(passphraseWaitWindow):
			}
			ex, err := serverguard.AcquireExclusive(cfg)
			require.NoError(t, err, "the database lock must be free while the command waits for input")
			require.NoError(t, ex.Release())

			_, err = w.WriteString("passphrase-before-lock-old\n")
			require.NoError(t, err)
			require.NoError(t, w.Close())
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatalf("%s did not return after the passphrase was written", tc.name)
			}
			select {
			case <-locked.taken:
			default:
				t.Fatalf("%s returned without trying the database lock: the case ends before the code under test", tc.name)
			}
		})
	}
}

type lockWatch struct {
	taken chan struct{}
	once  sync.Once
}

// watchDatabaseLock wraps the acquireExclusive seam: the real lock, after
// closing taken when the command first asks for it.
func watchDatabaseLock(t *testing.T) *lockWatch {
	t.Helper()
	lw := &lockWatch{taken: make(chan struct{})}
	old := acquireExclusive
	t.Cleanup(func() { acquireExclusive = old })
	acquireExclusive = func(cfg *config.Config) (*serverguard.Exclusive, error) {
		lw.once.Do(func() { close(lw.taken) })
		return old(cfg)
	}
	return lw
}

// holdStdin makes os.Stdin a pipe nothing has been written to yet: a read
// blocks until the test writes the returned end and closes it.
func holdStdin(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old; _ = r.Close() })
	return w
}

func setPassphraseSource(t *testing.T, dst *crypto.PassphraseSource, src crypto.PassphraseSource) {
	t.Helper()
	old := *dst
	t.Cleanup(func() { *dst = old })
	*dst = src
}
