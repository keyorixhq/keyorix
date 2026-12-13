package encryptionops

// key_writer_lock_first_test.go (KEY-LOCK-TAILS-1): the two commands that
// create keys, init and `auth-encryption enable`, take the exclusive key lock
// before anything can be written, and check an interrupted restore's journal
// under that lock as the last step before key creation.

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// keyCreators runs each key-creating command with opts on a key directory with
// no keys.
func keyCreators() map[string]func(cfg *config.Config, opts ...Option) error {
	return map[string]func(cfg *config.Config, opts ...Option) error{
		"init": func(cfg *config.Config, opts ...Option) error {
			return InitWithConfig(cfg, zeroPassSrc(), opts...)
		},
		"auth-enable": func(cfg *config.Config, opts ...Option) error {
			return EnableAuthEncryptionWithConfig(cfg, false, zeroPassSrc(), opts...)
		},
		"auth-enable --force": func(cfg *config.Config, opts ...Option) error {
			return EnableAuthEncryptionWithConfig(cfg, true, zeroPassSrc(), opts...)
		},
	}
}

// TestKeyCreators_RefuseRestoreJournalThatAppearsBeforeKeyCreation: a restore
// journal written after the command's first journal check (here by its audit
// write, the last step before key creation) is refused, and no key file is
// created. At main `auth-encryption enable` and init checked only once, before
// the passphrase, the database and the audit write, and then created a salt
// and a DEK beside the journal.
func TestKeyCreators_RefuseRestoreJournalThatAppearsBeforeKeyCreation(t *testing.T) {
	for name, run := range keyCreators() {
		t.Run(name, func(t *testing.T) {
			chdirTemp(t)
			setPassphraseEnv(t, testBaselinePassphrase)
			cfg := testConfig(true)
			before := keyFilesSnapshot(t, restoreJournalKeyFiles...)

			out, err := captureOutput(t, func() error {
				return run(cfg, WithAuditFirst(func() error {
					writeRestoreJournal(t, cfg)
					return nil
				}))
			})
			if after := keyFilesSnapshot(t, restoreJournalKeyFiles...); !bytes.Equal(before, after) {
				t.Fatalf("%s created key files beside a restore journal that appeared before key creation (err %v):\nbefore:\n%s\nafter:\n%s", name, err, before, after)
			}
			if err == nil || !strings.Contains(err.Error(), "admin restore --recover") {
				t.Fatalf("%s: want the journal's refusal, got %v\n%s", name, err, out)
			}
		})
	}
}

// TestKeyCreators_RefuseHeldKeyLockBeforeCreatingKeys: while another process
// holds the key directory's exclusive lock (a live server, a rotation), a
// key-creating command refuses with the lock's hint and creates no key file
// and runs no audit write. At main `auth-encryption enable` created the salt
// and the DEK first and only then was refused its shared lock.
func TestKeyCreators_RefuseHeldKeyLockBeforeCreatingKeys(t *testing.T) {
	for name, run := range keyCreators() {
		t.Run(name, func(t *testing.T) {
			chdirTemp(t)
			setPassphraseEnv(t, testBaselinePassphrase)
			cfg := testConfig(true)
			holder := encryption.NewService(&cfg.Storage.Encryption, ".")
			if err := holder.AcquireExclusiveKeyLock(); err != nil {
				t.Fatalf("holder lock: %v", err)
			}
			t.Cleanup(holder.Shutdown)
			before := keyFilesSnapshot(t, restoreJournalKeyFiles...)

			audited := false
			out, err := captureOutput(t, func() error {
				return run(cfg, WithAuditFirst(func() error { audited = true; return nil }))
			})
			if after := keyFilesSnapshot(t, restoreJournalKeyFiles...); !bytes.Equal(before, after) {
				t.Fatalf("%s created key files while another process held the key lock (err %v):\nbefore:\n%s\nafter:\n%s", name, err, before, after)
			}
			if err == nil || !strings.Contains(err.Error(), "stop it or wait for it to finish") {
				t.Fatalf("%s: want the key-lock refusal, got %v\n%s", name, err, out)
			}
			if audited {
				t.Fatalf("%s ran its audit write although it was refused the key lock", name)
			}
			if _, statErr := os.Stat("dek.key"); !os.IsNotExist(statErr) {
				t.Fatalf("%s: dek.key exists after the refusal: %v", name, statErr)
			}
		})
	}
}
