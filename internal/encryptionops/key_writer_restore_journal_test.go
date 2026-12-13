package encryptionops

// key_writer_restore_journal_test.go: every encryptionops command that writes
// key material refuses beside an interrupted `admin restore` journal and leaves
// every key file byte-identical (INV-RESTOREJOURNAL-key-writers-refuse-while-present),
// and the auth key writers refuse a pending-only key directory the way
// openKeyWriter does (they share lockKeyDirForWrite).

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// restoreJournalKeyFiles is every key file a writer could create, replace,
// promote or delete in the fixtures' key directory.
var restoreJournalKeyFiles = []string{"dek.key", "dek.key.pending", "kek.salt", "kek.salt.pending", keyfiles.ManifestFileName}

func writeRestoreJournal(t *testing.T, cfg *config.Config) {
	t.Helper()
	journal, err := restorejournal.Path(cfg)
	if err != nil || journal == "" {
		t.Fatalf("restorejournal.Path: %q, %v", journal, err)
	}
	if err := os.WriteFile(journal, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestKeyWriters_RefuseBesideRestoreJournal: with a restore journal present,
// each key writer refuses with the journal's remedy and changes no key file:
// with the key files present, with only dek.key.pending (the restore staged it
// and crash recovery would promote it), and, for the two commands that create
// keys (init, auth-encryption enable), with no key files at all, where they
// would complete a half-installed set with keys that never wrapped its data.
// `auth-encryption enable` had no journal check: it generated a salt and a DEK
// beside the journal.
func TestKeyWriters_RefuseBesideRestoreJournal(t *testing.T) {
	writers := kekEpochWriters()
	writers["auth-enable"] = func(_ *testing.T, cfg *config.Config) error {
		return EnableAuthEncryptionWithConfig(cfg, false, zeroPassSrc())
	}
	writers["auth-enable --force"] = func(_ *testing.T, cfg *config.Config) error {
		return EnableAuthEncryptionWithConfig(cfg, true, zeroPassSrc())
	}
	writers["init"] = func(_ *testing.T, cfg *config.Config) error {
		return InitWithConfig(cfg, zeroPassSrc())
	}
	creators := map[string]bool{"auth-enable": true, "auth-enable --force": true, "init": true}

	for name, run := range writers {
		for _, keys := range []string{"present", "only dek.key.pending", "absent"} {
			if keys == "absent" && !creators[name] {
				continue // refused as missing keys before anything else
			}
			t.Run(name+"/keys "+keys, func(t *testing.T) {
				chdirTemp(t)
				var cfg *config.Config
				if keys == "absent" {
					cfg = testConfig(true)
					setPassphraseEnv(t, testBaselinePassphrase)
				} else {
					cfg, _, _ = kekFixture(t)
				}
				if keys == "only dek.key.pending" {
					if err := os.Rename("dek.key", "dek.key.pending"); err != nil {
						t.Fatal(err)
					}
				}
				writeRestoreJournal(t, cfg)
				before := keyFilesSnapshot(t, restoreJournalKeyFiles...)

				out, err := captureOutput(t, func() error { return run(t, cfg) })
				if after := keyFilesSnapshot(t, restoreJournalKeyFiles...); !bytes.Equal(before, after) {
					t.Fatalf("%s changed the key files beside an interrupted restore journal (err %v):\nbefore:\n%s\nafter:\n%s", name, err, before, after)
				}
				if err == nil || !strings.Contains(err.Error(), "admin restore --recover") {
					t.Fatalf("%s beside an interrupted restore journal: want the journal's refusal, got %v\n%s", name, err, out)
				}
			})
		}
	}
}

// TestKeyWriters_PendingOnlyRefuseAndKeepIt: no journal, and dek.key.pending is
// the only wrapped DEK in the directory (dek.key gone), with and without a
// committed redo marker. Every key writer refuses it as an incomplete key set
// at the shared manifest step, before crash recovery could discard the file or
// promote it, and leaves every key file byte-identical: the auth writers
// (auth-encryption rotate, migrate) behave as rotate (openKeyWriter) does.
func TestKeyWriters_PendingOnlyRefuseAndKeepIt(t *testing.T) {
	writers := map[string]func(cfg *config.Config) error{
		"rotate":      func(cfg *config.Config) error { return RotateWithConfig(cfg, true, false, zeroPassSrc()) },
		"auth-rotate": func(cfg *config.Config) error { return RotateAuthEncryptionWithConfig(cfg, true, zeroPassSrc()) },
		"auth-migrate": func(cfg *config.Config) error {
			return MigrateAuthDataWithConfig(cfg, false, zeroPassSrc())
		},
	}
	for name, run := range writers {
		for _, marker := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/redo marker %v", name, marker), func(t *testing.T) {
				chdirTemp(t)
				cfg, _, _ := interruptedRotationFixture(t)
				if !marker {
					db := migrateEncOpsTables(t, testDBFile)
					err := db.Where("key = ?", dekRotationRedoMarkerKey).Delete(&models.SystemMetadata{}).Error
					closeTestDB(db)
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Remove("dek.key"); err != nil {
					t.Fatal(err)
				}
				before := keyFilesSnapshot(t, restoreJournalKeyFiles...)
				out, err := captureOutput(t, func() error { return run(cfg) })
				if after := keyFilesSnapshot(t, restoreJournalKeyFiles...); !bytes.Equal(before, after) {
					t.Fatalf("%s changed the key files of a pending-only key directory (err %v):\nbefore:\n%s\nafter:\n%s", name, err, before, after)
				}
				if err == nil || !strings.Contains(err.Error(), "incomplete set") {
					t.Fatalf("%s with only dek.key.pending: want the incomplete-key-set refusal, got %v\n%s", name, err, out)
				}
			})
		}
	}
}
