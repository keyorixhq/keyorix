package encryptionops

// key_writer_lock_before_db_test.go (KEY-LOCK-TAILS-2): a key-creating
// command takes the exclusive key lock before it opens the database, so a
// refusal leaves no database file behind.

import (
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/encryption"
)

// TestKeyCreators_RefusedKeyLockLeavesNoDatabaseFile: while another process
// holds the key directory's exclusive lock (a restore that has not yet
// written its journal, a live server), a key-creating command, --force
// included, is refused and creates no SQLite file. The holder then writes its
// journal, as a restore does; the database path must still be free. At main
// `auth-encryption enable` opened (and so created) the database before the
// lock, and the empty file made the restore fail closed with its journal kept.
func TestKeyCreators_RefusedKeyLockLeavesNoDatabaseFile(t *testing.T) {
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
			if _, err := os.Stat(testDBFile); !os.IsNotExist(err) {
				t.Fatalf("precondition: %s exists before the command: %v", testDBFile, err)
			}

			out, err := captureOutput(t, func() error { return run(cfg) })
			if err == nil || !strings.Contains(err.Error(), "stop it or wait for it to finish") {
				t.Fatalf("%s: want the key-lock refusal, got %v\n%s", name, err, out)
			}
			writeRestoreJournal(t, cfg)
			if _, statErr := os.Stat(testDBFile); !os.IsNotExist(statErr) {
				t.Fatalf("%s created the database file %s although it was refused the key lock (err %v): %v", name, testDBFile, err, statErr)
			}
		})
	}
}
