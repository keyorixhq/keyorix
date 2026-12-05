package encryption

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// tpmClassOf returns the class of a classified TPM provider refusal, or "" if
// err carries none. It matches by method, not by type, so the test states the
// requirement without depending on how the class type is spelled.
func tpmClassOf(err error) string {
	var c interface{ TPMClass() string }
	if errors.As(err, &c) {
		return c.TPMClass()
	}
	return ""
}

// TestTPMBoot_BlobMissingWithDEKRefuses (ADR-117 D5, design-rd-tpm-seal T1):
// the live service's TPM provider must never seal a new KEK while a wrapped DEK
// exists. A new KEK cannot unwrap that DEK, so minting one turns "the blob is
// on an unmounted volume" into a second, wrong blob next to the data. The
// refusal is the blob-missing class, it comes before any TPM access (the device
// path here does not exist), and nothing is written to the key directory.
func TestTPMBoot_BlobMissingWithDEKRefuses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present string // key material present next to the missing blob
	}{
		{"wrapped DEK", "dek.key"},
		{"pending DEK write", "dek.key.pending"},
		{"key-set manifest", "keyset.manifest.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			require(os.WriteFile(filepath.Join(dir, tc.present), []byte("existing key material"), 0o600))
			cfg := &config.EncryptionConfig{
				Enabled: true,
				DEKPath: "dek.key",
				KeyProvider: config.KeyProviderConfig{
					Type:           "tpm",
					TPMDevice:      filepath.Join(dir, "no-such-tpm"),
					WrappedKeyPath: "kek.tpm",
				},
			}
			before := listDir(t, dir)

			err := NewService(cfg, dir).Initialize("")
			if err == nil {
				t.Fatal("Initialize succeeded with the sealed blob missing and key material present")
			}
			if got := tpmClassOf(err); got != "blob-missing" {
				t.Fatalf("refusal class = %q, want %q; error: %v", got, "blob-missing", err)
			}
			if _, serr := os.Stat(filepath.Join(dir, "kek.tpm")); !os.IsNotExist(serr) {
				t.Fatalf("a sealed blob was written next to existing key material (stat err %v)", serr)
			}
			if after := listDir(t, dir); after != before {
				t.Fatalf("the key directory changed on refusal:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

// TestTPMBoot_MigrationTargetMaySeal: the migrate-provider target builder
// (NewKeyProviderFromConfig) is the one place a missing tpm blob next to a
// wrapped DEK is expected: the DEK is about to be re-wrapped under the new
// KEK. Its provider must therefore not stop at the blob-missing refusal; with
// no TPM here it fails at the device instead.
func TestTPMBoot_MigrationTargetMaySeal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dek.key"), []byte("wrapped under the old KEK"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.EncryptionConfig{
		Enabled: true,
		DEKPath: "dek.key",
		KeyProvider: config.KeyProviderConfig{
			Type:           "tpm",
			TPMDevice:      filepath.Join(dir, "no-such-tpm"),
			WrappedKeyPath: "kek.tpm",
		},
	}
	p, err := NewKeyProviderFromConfig(cfg, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	kek, err := p.KEK()
	if err == nil || kek != nil {
		t.Fatalf("KEK() with no TPM device returned key=%v err=%v", kek != nil, err)
	}
	if got := tpmClassOf(err); got != "tpm-unavailable" {
		t.Fatalf("migration target class = %q, want %q; error: %v", got, "tpm-unavailable", err)
	}
}

func listDir(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := ""
	for _, e := range ents {
		s += e.Name() + " "
	}
	return s
}
