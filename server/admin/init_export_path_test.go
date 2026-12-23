package admin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// #5983: init refuses a root-key export inside the server's data directories,
// the rule the server applies at its first start, before it writes anything.
func TestCheckInitExportPath(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	if err := os.Mkdir(filepath.Join(work, "keys"), 0o750); err != nil {
		t.Fatal(err)
	}
	media := t.TempDir() // stands for the removable media: outside every data directory
	link := filepath.Join(media, "into-data")
	if err := os.Symlink(work, link); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(work, "conf", "keyorix.yaml")
	if err := os.Mkdir(filepath.Dir(configPath), 0o750); err != nil {
		t.Fatal(err)
	}
	exists := filepath.Join(media, "taken.key")
	if err := os.WriteFile(exists, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	choice := func(rootKey, path string) *certChoice {
		return &certChoice{Mode: config.CertSourcePrivateCA, RootKey: rootKey, ExportPath: path}
	}
	cases := []struct {
		name    string
		choice  *certChoice
		wantErr string // "" = accepted
	}{
		{"working directory", choice(config.CertRootKeyExport, filepath.Join(work, "root.key")), "inside the server's data directory"},
		{"key directory", choice(config.CertRootKeyExport, filepath.Join(work, "keys", "root.key")), "inside the server's data directory"},
		{"config directory", choice(config.CertRootKeyExport, filepath.Join(work, "conf", "root.key")), "inside the server's data directory"},
		{"media path linked into the working directory", choice(config.CertRootKeyExport, filepath.Join(link, "root.key")), "inside the server's data directory"},
		{"already exists", choice(config.CertRootKeyExport, exists), "already exists"},
		{"removable media", choice(config.CertRootKeyExport, filepath.Join(media, "root.key")), ""},
		{"no export path", choice(config.CertRootKeyExport, ""), ""},
		{"discard", choice(config.CertRootKeyDiscard, ""), ""},
		{"other source", &certChoice{Mode: config.CertSourceProxy}, ""},
		{"no choice", nil, ""},
	}
	for _, tc := range cases {
		err := checkInitExportPath(tc.choice, configPath)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: refused: %v", tc.name, err)
		case tc.wantErr != "" && err == nil:
			t.Errorf("%s: accepted, want a refusal containing %q", tc.name, tc.wantErr)
		case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
			t.Errorf("%s: error %q does not contain %q", tc.name, err, tc.wantErr)
		}
	}
}
