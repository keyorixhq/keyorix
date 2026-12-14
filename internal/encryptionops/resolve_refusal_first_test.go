package encryptionops

// ADMIN-ORDER-TAILS-2: the Resolve* half of each key command runs its refusals
// before it reads the master passphrase, so a refused command (no --confirm,
// encryption disabled, remote storage, no --to-type) never prompts or waits on
// --passphrase-stdin. Each case passes a passphrase file that does not exist:
// reading the source would fail with that path in the error, so an error that
// names the refusal and not the file shows the source was never read.

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
)

func TestResolvePassphrase_RefusesBeforeReadingTheSource(t *testing.T) {
	chdirTemp(t)
	missing := filepath.Join(t.TempDir(), "no-such-passphrase-file")
	src := crypto.PassphraseSource{FilePath: missing}
	remote := func() *config.Config { c := testConfig(true); c.Storage.Type = "remote"; return c }
	resolveOne := func(p []byte, err error) error { return err }
	resolveTwo := func(a, b []byte, err error) error { return err }

	cases := []struct {
		name    string
		resolve func() error
		want    string
	}{
		{"init, encryption disabled", func() error { return resolveOne(ResolveInitPassphrase(testConfig(false), src)) }, "encryption is disabled"},
		{"rotate, no --confirm", func() error { return resolveOne(ResolveRotatePassphrase(testConfig(true), false, false, src)) }, "--confirm"},
		{"rotate --dry-run, remote", func() error { return resolveOne(ResolveRotatePassphrase(remote(), false, true, src)) }, "must run on the server host"},
		{"upgrade-aad, remote", func() error { return resolveOne(ResolveUpgradeAADPassphrase(remote(), src)) }, "must run on the server host"},
		{"fix-perms, encryption disabled", func() error { return resolveOne(ResolveFixPermsPassphrase(testConfig(false), src)) }, "encryption is disabled"},
		{"migrate-provider, no --to-type", func() error {
			return resolveTwo(ResolveMigrateProviderPassphrases(testConfig(true), MigrateOpts{}, true, src, src))
		}, "--to-type is required"},
		{"migrate-provider, no --confirm", func() error {
			return resolveTwo(ResolveMigrateProviderPassphrases(testConfig(true), MigrateOpts{ToType: "password"}, false, src, src))
		}, "--confirm"},
		{"auth-encryption enable, encryption disabled", func() error { return resolveOne(ResolveAuthEnablePassphrase(testConfig(false), src)) }, "encryption is disabled"},
		{"auth-encryption rotate, no --confirm", func() error { return resolveOne(ResolveAuthRotatePassphrase(testConfig(true), false, src)) }, "--confirm"},
		{"auth-encryption migrate, encryption disabled", func() error { return resolveOne(ResolveAuthMigratePassphrase(testConfig(false), src)) }, "encryption is disabled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.resolve()
			if err == nil {
				t.Fatal("resolved a passphrase for a command that must be refused")
			}
			if !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), missing) {
				t.Fatalf("error %q: want the refusal (%q) without reading the passphrase file", err, tc.want)
			}
		})
	}

	// The control: with nothing to refuse, the same source is read and fails on
	// the missing file, so the cases above are not green for another reason.
	_, err := ResolveFixPermsPassphrase(testConfig(true), src)
	if err == nil || !strings.Contains(err.Error(), "no-such-passphrase-file") {
		t.Fatalf("control: want the passphrase file read and refused, got %v", err)
	}
}
