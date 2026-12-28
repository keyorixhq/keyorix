package main

// KEYS-VERIFY-FIX-1 (INFOSEC-KEYS-VERIFY-1 S1): a key set without a key-set
// manifest (an install that predates it, or a manifest deleted by hand) is
// recorded only after this start has opened it. A start refused at DEK unwrap
// (a wrong kek.salt restored, a wrong file/exec KEK) used to adopt the files
// that did not open, and then refused the right kek.salt the operator put back
// as "a file from another generation" until the manifest was deleted by hand.

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
)

func randomHex32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return []byte(hex.EncodeToString(b))
}

func TestServerStart_RefusedUnwrapOnPreManifestSetAdoptsNothing(t *testing.T) {
	cases := []struct {
		name string
		// setup configures the provider; it returns the file whose content the
		// operator gets wrong and then puts back.
		setup func(t *testing.T, cfg *config.Config, dir, keys string) string
	}{
		{"password, wrong kek.salt restored", func(t *testing.T, cfg *config.Config, _, keys string) string {
			t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceOldPassphrase)
			return filepath.Join(keys, "kek.salt")
		}},
		{"file, wrong KEK file", func(t *testing.T, cfg *config.Config, dir, _ string) string {
			kek := filepath.Join(dir, "kek.hex")
			require.NoError(t, os.WriteFile(kek, randomHex32(t), 0o600))
			cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "file", FilePath: kek}
			return kek
		}},
		{"exec, wrong KEK from the resolver", func(t *testing.T, cfg *config.Config, dir, _ string) string {
			kek := filepath.Join(dir, "kek.hex")
			require.NoError(t, os.WriteFile(kek, randomHex32(t), 0o600))
			cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "exec", ExecCommand: []string{"/bin/cat", kek}}
			return kek
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			keys := filepath.Join(dir, "keys")
			require.NoError(t, os.MkdirAll(keys, 0o700))
			cfg := kekFenceSQLiteConfig(filepath.Join(dir, "secrets.db"), keys)
			material := tc.setup(t, cfg, dir, keys)
			kekFenceMigrate(t, cfg)
			first, err := initializeEncryption(cfg, nil)
			require.NoError(t, err, "first boot")
			first.Shutdown()

			manifest := filepath.Join(keys, keyfiles.ManifestFileName)
			require.NoError(t, os.Remove(manifest), "a pre-manifest install")
			right, err := os.ReadFile(material)
			require.NoError(t, err)
			wrong := randomHex32(t)
			if filepath.Base(material) == "kek.salt" {
				wrong = make([]byte, len(right))
				_, err = rand.Read(wrong)
				require.NoError(t, err)
			}
			require.NoError(t, os.WriteFile(material, wrong, 0o600))

			svc, err := initializeEncryption(cfg, nil)
			if svc != nil {
				svc.Shutdown()
			}
			require.Error(t, err, "a start with the wrong %s must be refused", filepath.Base(material))
			require.NoFileExists(t, manifest, "the refused start recorded key files that did not open (refusal: %v)", err)

			// The operator puts the right file back: the next start opens the set
			// and only then records it. The refused start's process would have
			// exited and released dek.lock; in this process the flock stays held,
			// so the next start reads a copy of the key directory, as it was left
			// (kekFenceCopyKeyDir copies every key file and the manifest, if any).
			after := filepath.Join(dir, "keys-after")
			kekFenceCopyKeyDir(t, keys, after)
			cfg2 := kekFenceSQLiteConfig(cfg.Storage.Database.Path, after)
			cfg2.Storage.Encryption.KeyProvider = cfg.Storage.Encryption.KeyProvider
			if filepath.Dir(material) == keys {
				material = filepath.Join(after, filepath.Base(material))
			}
			manifest = filepath.Join(after, keyfiles.ManifestFileName)
			require.NoError(t, os.WriteFile(material, right, 0o600))
			svc, err = initializeEncryption(cfg2, nil)
			require.NoError(t, err, "the right %s put back must boot", filepath.Base(material))
			svc.Shutdown()
			m, err := keyfiles.LoadManifest(manifest)
			require.NoError(t, err, "the start that opened the set adopts it")
			require.Equal(t, keyfiles.OpAdopted, m.Files["dek.key"].Operation)
		})
	}
}
