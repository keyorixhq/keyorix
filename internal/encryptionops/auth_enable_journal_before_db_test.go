package encryptionops

// auth_enable_journal_before_db_test.go (AUTH-ENCRYPTION-JOURNAL-1, #5306
// family): `auth-encryption enable` reads the restore journal again once it
// holds the key lock and before it opens the database, so a restore that
// started between its first check and the lock leaves no SQLite file behind.

import (
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestAuthEnable_RefusesJournalThatAppearsBeforeTheDatabaseOpen: the journal
// is absent at enable's first check and appears once enable holds the key
// lock (a restore run with --force, which takes only the database lock, while
// the live database is moved aside). Enable refuses with the journal's remedy
// and creates no database file, with and without key files. At main it opened
// (and so created) the database first and refused only afterwards.
func TestAuthEnable_RefusesJournalThatAppearsBeforeTheDatabaseOpen(t *testing.T) {
	fixtures := map[string]func(t *testing.T) *config.Config{
		"no keys": func(t *testing.T) *config.Config {
			setPassphraseEnv(t, testBaselinePassphrase)
			return testConfig(true)
		},
		"keys present": func(t *testing.T) *config.Config {
			cfg, _, _ := kekFixture(t)
			return cfg
		},
	}
	for creator, run := range keyCreators() {
		if !strings.HasPrefix(creator, "auth-enable") {
			continue
		}
		for fixture, arrange := range fixtures {
			t.Run(creator+"/"+fixture, func(t *testing.T) {
				chdirTemp(t)
				cfg := arrange(t)
				for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
					if err := os.Remove(testDBFile + suffix); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
				}
				old := authEnableLockedHook
				authEnableLockedHook = func() { writeRestoreJournal(t, cfg) }
				t.Cleanup(func() { authEnableLockedHook = old })

				out, err := captureOutput(t, func() error { return run(cfg) })
				if err == nil || !strings.Contains(err.Error(), "admin restore --recover") {
					t.Fatalf("%s: want the journal's refusal, got %v\n%s", creator, err, out)
				}
				if _, statErr := os.Stat(testDBFile); !os.IsNotExist(statErr) {
					t.Fatalf("%s created the database file %s beside a restore journal (err %v): %v", creator, testDBFile, err, statErr)
				}
			})
		}
	}
}
