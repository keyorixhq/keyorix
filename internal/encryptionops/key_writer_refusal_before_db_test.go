package encryptionops

// key_writer_refusal_before_db_test.go (AUTH-ENCRYPTION-JOURNAL-1, #5306): a
// key writer that is refused by the key lock or by an interrupted-restore
// journal is refused before it opens the database, so it leaves no database
// file behind, as the key creators do (key_writer_lock_before_db_test.go).

import (
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// TestKeyWriters_RefusedBeforeOpeningTheDatabase: the key files are in place
// and the live database path is empty, as while `admin restore` has moved the
// database aside to install the archive's. With the key lock held by another
// process, or with the restore's journal present, every key writer is refused
// with that reason and creates no SQLite file. At main `auth-encryption
// rotate` and `migrate` opened (and so created) the database before
// openAuthKeyWriter took the lock and read the journal.
func TestKeyWriters_RefusedBeforeOpeningTheDatabase(t *testing.T) {
	writers := kekEpochWriters()
	writers["auth-migrate --dry-run"] = func(_ *testing.T, cfg *config.Config) error {
		return MigrateAuthDataWithConfig(cfg, true, zeroPassSrc())
	}
	refusals := map[string]struct {
		arrange func(t *testing.T, cfg *config.Config)
		want    string
	}{
		"key lock held": {
			arrange: func(t *testing.T, cfg *config.Config) {
				holder := encryption.NewService(&cfg.Storage.Encryption, ".")
				if err := holder.AcquireExclusiveKeyLock(); err != nil {
					t.Fatalf("holder lock: %v", err)
				}
				t.Cleanup(holder.Shutdown)
			},
			want: "already holds the DEK lock",
		},
		"restore journal present": {
			arrange: writeRestoreJournal,
			want:    "admin restore --recover",
		},
	}
	for name, run := range writers {
		for refusal, r := range refusals {
			t.Run(name+"/"+refusal, func(t *testing.T) {
				chdirTemp(t)
				cfg, _, _ := kekFixture(t)
				for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
					if err := os.Remove(testDBFile + suffix); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
				}
				r.arrange(t, cfg)

				out, err := captureOutput(t, func() error { return run(t, cfg) })
				if err == nil || !strings.Contains(err.Error(), r.want) {
					t.Fatalf("%s with %s: want a refusal containing %q, got %v\n%s", name, refusal, r.want, err, out)
				}
				if _, statErr := os.Stat(testDBFile); !os.IsNotExist(statErr) {
					t.Fatalf("%s created the database file %s although it was refused (%s; err %v): %v",
						name, testDBFile, refusal, err, statErr)
				}
			})
		}
	}
}
