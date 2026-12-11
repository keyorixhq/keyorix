package encryptionops

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
)

// TestAuthKeyWriter_FinishesInterruptedRotateKEK: a rotate-kek killed in its
// hazard window (dek.key already the new wrap, kek.salt still the old one,
// kek.salt.pending holding the new salt, the manifest staged) is finished by
// every key writer's ReconcileKeySet step, as server boot does. The auth
// writers (auth-encryption rotate, migrate) went straight to Initialize, which
// read the old salt, derived the wrong KEK and refused with a passphrase error
// while the real remedy (the key set is half-rotated) was never applied.
func TestAuthKeyWriter_FinishesInterruptedRotateKEK(t *testing.T) {
	writers := map[string]func(cfg *config.Config) error{
		"auth-rotate": func(cfg *config.Config) error {
			return RotateAuthEncryptionWithConfig(cfg, true, zeroPassSrc())
		},
		"auth-migrate": func(cfg *config.Config) error {
			return MigrateAuthDataWithConfig(cfg, false, zeroPassSrc())
		},
	}
	for name, run := range writers {
		t.Run(name, func(t *testing.T) {
			dir := chdirTemp(t)
			cfg, _, _ := kekFixture(t)
			db := migrateEncOpsTables(t, testDBFile)
			closeTestDB(db)

			read := func(p string) []byte {
				t.Helper()
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			manifest, err := keyfiles.ManifestPath(&cfg.Storage.Encryption, dir)
			if err != nil {
				t.Fatal(err)
			}
			oldSalt, oldDEK, oldManifest := read("kek.salt"), read("dek.key"), read(manifest)

			// A completed rotate-kek on the same keys yields the new salt and the
			// new wrap of the SAME DEK.
			setNewPassphraseEnv(t, testNewPassphrase)
			if out, err := captureOutput(t, func() error {
				return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
			}); err != nil {
				t.Fatalf("RotateKEKWithConfig: %v\n%s", err, out)
			}
			newSalt, newDEK := read("kek.salt"), read("dek.key")

			// Rebuild the state a kill right after the DEK rename leaves.
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.WriteFile("kek.salt", oldSalt, 0o600))
			must(os.WriteFile("dek.key", oldDEK, 0o600))
			must(os.WriteFile(manifest, oldManifest, 0o600))
			w, err := keyfiles.NewSetWriter(&cfg.Storage.Encryption, dir)
			must(err)
			must(w.StageManifest(keyfiles.OpRotateKEK, map[string][]byte{
				filepath.Join(dir, "kek.salt"): newSalt,
				filepath.Join(dir, "dek.key"):  newDEK,
			}))
			must(os.WriteFile("kek.salt.pending", newSalt, 0o600))
			must(os.WriteFile("dek.key", newDEK, 0o600))

			// The operator now holds the NEW passphrase.
			setPassphraseEnv(t, testNewPassphrase)
			if out, err := captureOutput(t, func() error { return run(cfg) }); err != nil {
				t.Fatalf("%s on a half-rotated key set: %v\n%s", name, err, out)
			}
			if got := read("kek.salt"); string(got) != string(newSalt) {
				t.Fatalf("%s: kek.salt is still the old salt after the key writer ran", name)
			}
			if _, err := os.Stat("kek.salt.pending"); !os.IsNotExist(err) {
				t.Fatalf("%s: kek.salt.pending was left behind (stat err %v)", name, err)
			}
		})
	}
}
