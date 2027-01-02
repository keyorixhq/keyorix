package edge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// TestSystemdUnit_CredentialAsSystemdHandsItOver reads the passphrase through the
// unit's own --passphrase-file argument from a credential laid out the way systemd
// lays it out for a service with User=: the file root-owned, mode 0440 (group
// root; the service user reads it through an ACL entry, and the group bits are
// the ACL mask), directly inside a root-owned $CREDENTIALS_DIRECTORY of mode 0500.
// Booting the shipped unit on Debian 13 (systemd 257) failed exactly here, with
// "is group- or world-readable (mode 0440)", and exit 78 (EDGE-BOOT-FIX-1): the
// boot test below runs as an ordinary user and cannot make a root-owned file, so
// it did not see it. The test uses secretenv's ownership hook for the root owner
// and runs the server's real flag parsing path (crypto.ResolvePassphrase).
// credentialsDirEnv is the variable systemd sets; spelled out (not
// secretenv.CredentialsDirEnv) so this test also compiles against a tree without it.
const credentialsDirEnv = "CREDENTIALS_DIRECTORY"

func TestSystemdUnit_CredentialAsSystemdHandsItOver(t *testing.T) {
	u := unitDirectives(t, "keyorix-server.service")
	execStart := u["Service"]["ExecStart"][0]
	name, _, _ := strings.Cut(u["Service"]["LoadCredential"][0], ":")

	credDir := t.TempDir()
	const passphrase = "edge-unit-test-passphrase-0123456789"
	if err := os.WriteFile(filepath.Join(credDir, name), []byte(passphrase+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(credDir, name), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(credDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(credDir, 0o700) })
	t.Setenv(credentialsDirEnv, credDir)

	var path string
	for arg := range strings.FieldsSeq(os.Expand(execStart, func(k string) string {
		if k == credentialsDirEnv {
			return credDir
		}
		t.Fatalf("ExecStart uses ${%s}, which this test does not provide", k)
		return ""
	})) {
		if v, ok := strings.CutPrefix(arg, "--passphrase-file="); ok {
			path = v
		}
	}
	if path != filepath.Join(credDir, name) {
		t.Fatalf("ExecStart's --passphrase-file is %q, want the credential %q", path, filepath.Join(credDir, name))
	}

	defer secretenv.OverrideOwnershipForTest(0, 990)() // root-owned file and directory, service uid 990
	got, err := crypto.ResolvePassphrase(crypto.PassphraseSource{FilePath: path}, "KEYORIX_UNUSED")
	if err != nil {
		t.Fatalf("the unit's credential, as systemd hands it over, is refused: %v", err)
	}
	if string(got) != passphrase {
		t.Fatalf("read %q, want the passphrase without its newline", got)
	}
}
