package encryptionops

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
)

// #5306: `encryption auth-encryption rotate` and `migrate` refuse while an
// interrupted `admin restore` journal is present, with the journal's
// operator message, before they touch a key file, as the other key writers
// (openKeyWriter) do. The pending-only case is the one that mattered: the
// restore staged dek.key.pending and the crash recovery promoted it into the
// DEK, then the rotation wrote under it.
func TestAuthKeyWriters_RefuseOnInterruptedRestoreJournal(t *testing.T) {
	commands := []struct {
		name string
		run  func(cfg *config.Config) error
	}{
		{"rotate", func(cfg *config.Config) error { return RotateAuthEncryptionWithConfig(cfg, true, zeroPassSrc()) }},
		{"migrate", func(cfg *config.Config) error { return MigrateAuthDataWithConfig(cfg, false, zeroPassSrc()) }},
	}
	for _, cmd := range commands {
		for _, pendingOnly := range []bool{false, true} {
			name := cmd.name + "/key files present"
			if pendingOnly {
				name = cmd.name + "/only dek.key.pending"
			}
			t.Run(name, func(t *testing.T) {
				chdirTemp(t)
				cfg, _, _ := rotateFixture(t)
				dekPath := cfg.Storage.Encryption.DEKPath
				if pendingOnly {
					if err := os.Rename(dekPath, dekPath+".pending"); err != nil {
						t.Fatal(err)
					}
				}
				before := keyFilesSnapshot(t, dekPath, dekPath+".pending")
				journal, err := restorejournal.Path(cfg)
				if err != nil || journal == "" {
					t.Fatalf("restorejournal.Path: %q, %v", journal, err)
				}
				if err := os.WriteFile(journal, []byte(`{}`), 0o600); err != nil {
					t.Fatal(err)
				}

				_, err = captureOutput(t, func() error { return cmd.run(cfg) })
				if err == nil || !strings.Contains(err.Error(), "admin restore --recover") {
					t.Fatalf("%s beside an interrupted restore journal: want the journal's refusal, got %v", cmd.name, err)
				}
				if after := keyFilesSnapshot(t, dekPath, dekPath+".pending"); !bytes.Equal(before, after) {
					t.Fatalf("%s changed the key files beside an interrupted restore journal", cmd.name)
				}
			})
		}
	}
}

// keyFilesSnapshot is the presence and content of each path, concatenated.
func keyFilesSnapshot(t *testing.T, paths ...string) []byte {
	t.Helper()
	var out []byte
	for _, p := range paths {
		b, err := os.ReadFile(p) // #nosec G304 -- this test's own key files
		switch {
		case os.IsNotExist(err):
			out = append(out, []byte("absent:"+p+"\n")...)
		case err != nil:
			t.Fatal(err)
		default:
			out = append(out, []byte("present:"+p+"\n")...)
			out = append(out, b...)
		}
	}
	return out
}
