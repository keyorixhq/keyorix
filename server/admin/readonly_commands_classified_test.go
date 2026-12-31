package admin

// readonly_commands_classified_test.go: the class guard for F2 of the keys
// audit. readOnlyKeyCommands is a hand-kept list, and review of #5437 found two
// readers (`encryption auth-encryption status`, `validate`) missing from it,
// both still writing a salt. This test walks every runnable admin command and
// fails until the command is either in readOnlyKeyCommands (exercised on an
// empty and a DEK-without-salt key dir) or classified below with a reason, so
// a new command cannot reach Service.Initialize unclassified.
//
// What it does not do: derive the class from the code. A reviewer checks the
// reason when a row is added; the classification below was traced by hand at
// the time of writing (RunE down to Service/AuthEncryption.Initialize).

import (
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Key-access classes for adminCommandKeyClass reasons.
const (
	keyClassWriter = "writer: "            // creates or rewrites key files by design
	keyClassReader = "reader via shared: " // reads the keys through a checked helper also exercised by readOnlyKeyCommands
	keyClassNone   = "no keys: "           // never reaches Service/AuthEncryption.Initialize
)

// adminCommandKeyClass classifies every runnable admin command that is not in
// readOnlyKeyCommands, keyed by CommandPath.
var adminCommandKeyClass = map[string]string{
	"admin __hold-lock-for-test":                keyClassNone + "takes only the database-presence lock (testhook.go)",
	"admin audit":                               keyClassNone + "permission audit of the config and key paths, no Initialize",
	"admin audit accept-loss":                   keyClassReader + "deriveCheckpointKeyWith -> unlockEncryptionService (requireKeyFilesPresent, as export-checkpoint-key)",
	"admin audit export-checkpoint":             keyClassNone + "lock + withUsableStorage only",
	"admin audit repair-row":                    keyClassReader + "deriveCheckpointKeyWith -> unlockEncryptionService (requireKeyFilesPresent, as export-checkpoint-key)",
	"admin audit restart-chain":                 keyClassReader + "deriveCheckpointKeyWith -> unlockEncryptionService (requireKeyFilesPresent, as export-checkpoint-key)",
	"admin check-admin-password":                keyClassNone + "password policy check only",
	"admin clear-login-lockout":                 keyClassNone + "storage.OpenGormDB only",
	"admin rotate-csrf-key":                     keyClassNone + "lock + withUsableStorage only, rotates a system_metadata row",
	"admin encryption auth-encryption enable":   keyClassWriter + "enables auth encryption and creates the keys when missing",
	"admin encryption auth-encryption migrate":  keyClassWriter + "re-encrypts auth rows through openAuthKeyWriter",
	"admin encryption auth-encryption rotate":   keyClassWriter + "rotates through openAuthKeyWriter",
	"admin encryption cleanup-old-keys":         keyClassWriter + "shreds leftover key copies after WrappedDEKExists and Initialize under the exclusive key lock",
	"admin encryption clear-stale-salt-pending": keyClassWriter + "removes a stale salt after StaleSaltPendingCandidate and WrappedDEKExists",
	"admin encryption fix-perms":                keyClassReader + "InitLocalKeyOpService(createKeys=false), as encryption status",
	"admin encryption init":                     keyClassWriter + "creates the key set of a new install",
	"admin encryption key-secret generate":      keyClassWriter + "generates a key set in a private temp dir",
	"admin encryption key-secret unpack":        keyClassWriter + "writes the key files of a manifest, no Initialize",
	"admin encryption migrate-provider":         keyClassWriter + "re-wraps the DEK through openKeyWriter",
	"admin encryption migrate-provider cleanup": keyClassWriter + "deletes migrate-backups under the exclusive key lock, no Initialize",
	"admin encryption rotate":                   keyClassWriter + "rotates through openKeyWriter (rotate --dry-run is in readOnlyKeyCommands)",
	"admin encryption rotate-kek":               keyClassWriter + "re-wraps the DEK through openKeyWriter",
	"admin encryption shamir-split":             keyClassNone + "splits a passphrase, takes no config and no Service",
	"admin encryption upgrade-aad":              keyClassWriter + "re-encrypts rows through openKeyWriter",
	"admin generate-secrets":                    keyClassNone + "writes install secret files, no Service",
	"admin init":                                keyClassNone + "only creates the key directories (MkdirAll), then OpenGormDB",
	"admin license-clock-reset":                 keyClassNone + "lock + withUsableStorage only",
	"admin migrate":                             keyClassNone + "storage factory CreateStorage, which never calls Initialize",
	"admin recover-admin":                       keyClassNone + "lock + withUsableStorage only",
	"admin recovery-key rotate":                 keyClassNone + "withUsableStorage only",
	"admin reset-mfa":                           keyClassNone + "lock + withUsableStorage only",
	"admin restore":                             keyClassWriter + "installs the archived key set; its reads go through requireKeyFilesPresentIn/unlockEncryptionService",
	"admin tls migrate":                         keyClassReader + "openTLSAdmin -> InitLocalKeyOpService(createKeys=false), as encryption status",
	"admin tls names add":                       keyClassReader + "openTLSAdmin -> InitLocalKeyOpService(createKeys=false), as encryption status",
	"admin tls names remove":                    keyClassReader + "openTLSAdmin -> InitLocalKeyOpService(createKeys=false), as encryption status",
	"admin tls reissue-issuer":                  keyClassReader + "openTLSAdmin -> InitLocalKeyOpService(createKeys=false), as encryption status",
	"admin tls rotate-ca":                       keyClassReader + "openTLSAdmin -> InitLocalKeyOpService(createKeys=false), as encryption status",
	"admin tls status":                          keyClassNone + "storage.OpenGormDB only",
	"admin validate":                            keyClassNone + "lock + withUsableStorage and the FIPS self-test, no keys",
	"admin verify-audit":                        keyClassNone + "reads --checkpoint-key-file, never the KEK or DEK",
}

// runnableAdminCommands returns the CommandPath of every runnable command under
// rootCmd, without cobra's own help and completion commands (added lazily by
// Execute, so present or not depending on test order).
func runnableAdminCommands() []string {
	var out []string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c != rootCmd && (c.Name() == "help" || c.Name() == "completion") {
			return
		}
		if c != rootCmd && c.Runnable() {
			out = append(out, c.CommandPath())
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
	sort.Strings(out)
	return out
}

func TestEveryAdminCommandIsClassifiedForKeyCreation(t *testing.T) {
	readers := map[string]bool{}
	for _, c := range readOnlyKeyCommands {
		cmd, _, err := rootCmd.Find(c.args)
		if err != nil || cmd == rootCmd {
			t.Fatalf("readOnlyKeyCommands entry %q does not name an admin command (err=%v)", c.name, err)
		}
		readers[cmd.CommandPath()] = true
	}

	runnable := runnableAdminCommands()
	if len(runnable) < 30 {
		t.Fatalf("walked only %d runnable admin commands; the walk is broken", len(runnable))
	}
	seen := map[string]bool{}
	for _, path := range runnable {
		seen[path] = true
		reason, classified := adminCommandKeyClass[path]
		switch {
		case readers[path]:
		case !classified:
			t.Errorf("admin command %q is not classified for key creation: add it to readOnlyKeyCommands "+
				"(readonly_commands_no_keygen_test.go) if it only reads the keys, or to adminCommandKeyClass "+
				"with %q, %q or %q and the reason", path, keyClassWriter, keyClassReader, keyClassNone)
		case !strings.HasPrefix(reason, keyClassWriter) && !strings.HasPrefix(reason, keyClassReader) &&
			!strings.HasPrefix(reason, keyClassNone):
			t.Errorf("adminCommandKeyClass[%q] = %q: the reason must start with a key-access class", path, reason)
		}
	}
	for path := range adminCommandKeyClass {
		if !seen[path] {
			t.Errorf("adminCommandKeyClass names %q, which is not a runnable admin command: remove the stale entry", path)
		}
	}
}
