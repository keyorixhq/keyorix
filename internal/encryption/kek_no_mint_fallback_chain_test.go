// kek_no_mint_fallback_chain_test.go — a primary that refuses to mint a KEK over
// a wrapped DEK must not hand the start to a fallback that mints one instead
// (INV-ENCRYPTION-kek-no-mint-over-wrapped-dek, KEYS-TAILS-1 item 3).
package encryption

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
)

// refusingProvider stands for a primary that refused with the no-mint error.
type refusingProvider struct{}

func (refusingProvider) Name() string { return "aws-kms" }
func (refusingProvider) KEK() ([]byte, error) {
	return nil, errors.New("kek.kms is missing and existing key material could not be ruled out, so a new one is not generated")
}

// TestKEKFallbackChain_RefusedPrimaryDoesNotMintInAFallback: the key directory
// holds a wrapped DEK, the primary's KEK file is missing (so it refuses to mint)
// and a fallback is configured with insecure_allow_weaker_kek_fallback so that
// every chain shape is allowed. MultiKeyProvider moves on to the fallback on any
// error, so the only thing that stops a fallback from creating a fresh KEK
// (salt, wrapped KEK, sealed blob) next to the data is the has-data probe that
// newKeyProviderFromConfig wires on every provider in the chain. The table
// covers every provider that generates a KEK file, as primary and as fallback.
func TestKEKFallbackChain_RefusedPrimaryDoesNotMintInAFallback(t *testing.T) {
	fakeCloudKMS(t)
	const pass = "no-mint-chain-pass"
	kinds := []struct {
		name string
		kp   func(blob, dir string) config.KeyProviderConfig
		blob string // the KEK file this kind generates, in the primary role
		fb   string // ... and in the fallback role (distinct, so a mint is attributable)
	}{
		{"password", func(_, _ string) config.KeyProviderConfig { return config.KeyProviderConfig{Type: "password"} }, "kek.salt", "kek.salt"},
		{"aws-kms", func(b, _ string) config.KeyProviderConfig {
			return config.KeyProviderConfig{Type: "aws-kms", KMSKeyID: "k", WrappedKeyPath: b}
		}, "kek.kms", "fb.kms"},
		{"gcp-kms", func(b, _ string) config.KeyProviderConfig {
			return config.KeyProviderConfig{Type: "gcp-kms", KMSKeyID: "k", WrappedKeyPath: b}
		}, "kek.kms", "fb.kms"},
		{"azure-kms", func(b, _ string) config.KeyProviderConfig {
			return config.KeyProviderConfig{Type: "azure-kms", KMSKeyID: "k", WrappedKeyPath: b}
		}, "kek.kms", "fb.kms"},
		{"tpm", func(b, dir string) config.KeyProviderConfig {
			return config.KeyProviderConfig{Type: "tpm", WrappedKeyPath: b, TPMDevice: filepath.Join(dir, "no-such-tpm")}
		}, "kek.tpm", "fb.tpm"},
	}
	for _, primary := range kinds {
		for _, fallback := range kinds {
			t.Run(primary.name+"->"+fallback.name, func(t *testing.T) {
				dir := t.TempDir()
				// The wrapped DEK the missing KEK files belonged to.
				if err := os.WriteFile(filepath.Join(dir, "dek.key"), []byte("existing wrapped DEK"), 0o600); err != nil {
					t.Fatal(err)
				}
				kp := primary.kp(primary.blob, dir)
				kp.Fallbacks = []config.KeyProviderConfig{fallback.kp(fallback.fb, dir)}
				kp.AllowWeakerFallback = true
				cfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt", KeyProvider: kp}
				before := listDir(t, dir)

				err := startKeys(cfg, dir, pass, false)
				if err == nil {
					t.Fatalf("%s -> %s: the start succeeded with every KEK file missing next to an existing wrapped DEK", primary.name, fallback.name)
				}
				for _, blob := range []string{primary.blob, fallback.fb} {
					if _, serr := os.Lstat(filepath.Join(dir, blob)); !os.IsNotExist(serr) {
						t.Errorf("%s -> %s: the chain minted a KEK file %s next to an existing wrapped DEK (start error: %v)", primary.name, fallback.name, blob, err)
					}
				}
				if after := listDir(t, dir); after != before {
					t.Errorf("%s -> %s: the key directory changed on a refused start:\nbefore %s\nafter  %s", primary.name, fallback.name, before, after)
				}
			})
		}
	}
}

// Control for the table above: a chain whose fallback has no has-data probe DOES
// mint after the primary refuses. Without it the table could pass because the
// fallback never ran, not because the probe stopped it.
func TestKEKFallbackChain_ControlBareFallbackMints(t *testing.T) {
	fakeCloudKMS(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dek.key"), []byte("existing wrapped DEK"), 0o600); err != nil {
		t.Fatal(err)
	}
	bare := crypto.NewKMSKeyProvider(fakeKMS{}, "gcp-kms", dir, "fb.kms")
	chain, err := crypto.NewMultiKeyProvider([]crypto.KeyProvider{refusingProvider{}, bare})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chain.KEK(); err != nil {
		t.Fatalf("control chain: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(dir, "fb.kms")); serr != nil {
		t.Fatalf("control: the bare fallback did not mint fb.kms (%v); the table above would be vacuous", serr)
	}
	if !strings.Contains(listDir(t, dir), "fb.kms") {
		t.Fatal("control: listing does not show the minted file")
	}
}
