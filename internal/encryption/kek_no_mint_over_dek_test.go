// kek_no_mint_over_dek_test.go — no KEK provider mints a new KEK while a
// wrapped DEK exists (KEYS-ROTATE-FIX-1 item 2, FABLE-INFOSEC-KEYS-1 F6).
package encryption

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
)

// fakeCloudKMS swaps the registered cloud-KMS constructors for ones that build
// the real crypto.KMSKeyProvider over the in-memory fakeKMS, so the live
// Service path (buildSingleProvider, the provider wiring) runs unchanged.
func fakeCloudKMS(t *testing.T) {
	t.Helper()
	saved := map[string]cloudKMSCtor{}
	for _, typ := range []string{"aws-kms", "gcp-kms", "azure-kms"} {
		saved[typ] = cloudKMSProviders[typ]
		cloudKMSProviders[typ] = func(_ context.Context, kp *config.KeyProviderConfig, baseDir string, _ KMSFallbackHook) (crypto.KeyProvider, error) {
			return crypto.NewKMSKeyProvider(fakeKMS{}, kp.Type, baseDir, kp.WrappedKeyPath), nil
		}
	}
	t.Cleanup(func() {
		for typ, ctor := range saved {
			if ctor == nil {
				delete(cloudKMSProviders, typ)
			} else {
				cloudKMSProviders[typ] = ctor
			}
		}
	})
}

// startKeys runs the key steps of a server start (reconcile: the key-set
// reconcile, then Initialize) or of `admin encryption init` and the other key
// commands that open the set without the reconcile (Initialize alone).
func startKeys(cfg *config.EncryptionConfig, dir, pass string, reconcile bool) error {
	svc := NewService(cfg, dir)
	defer svc.Shutdown()
	if reconcile {
		if err := svc.ReconcileKeySet(); err != nil {
			return err
		}
	}
	return svc.Initialize(pass)
}

// TestKEKProviders_NeverMintOverAnExistingWrappedDEK: a key directory holds a
// wrapped DEK but the provider's own KEK file (salt, wrapped KEK, sealed blob)
// is missing, for example on a volume that is not mounted. A new KEK cannot
// unwrap that DEK, so the start must refuse and write no KEK file: a minted
// one sits next to the data as a second, wrong key that the right one has to
// be put back over. Each case runs with the key-set manifest present and with
// it absent (an install from before the manifest, or one deleted by hand).
func TestKEKProviders_NeverMintOverAnExistingWrappedDEK(t *testing.T) {
	fakeCloudKMS(t)
	const pass = "no-mint-pass"
	providers := []struct {
		name string
		kp   config.KeyProviderConfig
		blob string // the provider's KEK file, relative to the key directory
		// realDEK: set up by a real first start (false: tpm, no device here,
		// so a placeholder dek.key stands for the wrapped DEK).
		realDEK bool
	}{
		{"password", config.KeyProviderConfig{Type: "password"}, "kek.salt", true},
		{"aws-kms", config.KeyProviderConfig{Type: "aws-kms", KMSKeyID: "k", WrappedKeyPath: "kek.kms"}, "kek.kms", true},
		{"gcp-kms", config.KeyProviderConfig{Type: "gcp-kms", KMSKeyID: "k", WrappedKeyPath: "kek.kms"}, "kek.kms", true},
		{"azure-kms", config.KeyProviderConfig{Type: "azure-kms", KMSKeyID: "k", WrappedKeyPath: "kek.kms"}, "kek.kms", true},
		{"tpm", config.KeyProviderConfig{Type: "tpm", WrappedKeyPath: "kek.tpm"}, "kek.tpm", false},
	}
	for _, p := range providers {
		for _, c := range []struct {
			path                string
			reconcile, manifest bool
		}{
			{"server-start/manifest", true, true},
			{"server-start/no-manifest", true, false},
			{"init/manifest", false, true},
			{"init/no-manifest", false, false},
		} {
			manifest := c.manifest
			t.Run(p.name+"/"+c.path, func(t *testing.T) {
				dir := t.TempDir()
				kp := p.kp
				if kp.Type == "tpm" {
					kp.TPMDevice = filepath.Join(dir, "no-such-tpm")
				}
				cfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt", KeyProvider: kp}
				if p.realDEK {
					if err := startKeys(cfg, dir, pass, true); err != nil {
						t.Fatalf("setup: first start: %v", err)
					}
					if err := os.Remove(filepath.Join(dir, p.blob)); err != nil {
						t.Fatalf("setup: remove %s: %v", p.blob, err)
					}
				} else if err := os.WriteFile(filepath.Join(dir, "dek.key"), []byte("existing wrapped DEK"), 0o600); err != nil {
					t.Fatal(err)
				}
				if !manifest {
					if err := os.Remove(filepath.Join(dir, keyfiles.ManifestFileName)); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
				}
				before := listDir(t, dir)

				err := startKeys(cfg, dir, pass, c.reconcile)
				if err == nil {
					t.Errorf("%s: the start succeeded with %s missing next to an existing wrapped DEK", p.name, p.blob)
				}
				if _, serr := os.Lstat(filepath.Join(dir, p.blob)); !os.IsNotExist(serr) {
					t.Errorf("%s: the start minted a new KEK file %s next to an existing wrapped DEK (start error: %v)", p.name, p.blob, err)
				}
				if after := listDir(t, dir); after != before {
					t.Errorf("%s: the key directory changed on a refused start:\nbefore %s\nafter  %s", p.name, before, after)
				}
			})
		}
	}
}
