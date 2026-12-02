package encryptionops

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
)

// auditFirstOps is every state-changing operation that takes WithAuditFirst,
// set up past its --confirm and argument checks.
func auditFirstOps(t *testing.T) []struct {
	name string
	// passphraseChecked: the passphrase is checked before the first write.
	passphraseChecked bool
	run               func(cfg *config.Config, opts ...Option) error
} {
	keyFile := filepath.Join(t.TempDir(), "raw.key")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(bytes.Repeat([]byte{9}, crypto.KEKSize))), 0o600); err != nil {
		t.Fatal(err)
	}
	return []struct {
		name              string
		passphraseChecked bool
		run               func(cfg *config.Config, opts ...Option) error
	}{
		{"init", false, func(cfg *config.Config, opts ...Option) error { return InitWithConfig(cfg, zeroPassSrc(), opts...) }},
		{"rotate", true, func(cfg *config.Config, opts ...Option) error {
			return RotateWithConfig(cfg, true, false, zeroPassSrc(), opts...)
		}},
		{"upgrade-aad", true, func(cfg *config.Config, opts ...Option) error {
			return UpgradeAADWithConfig(cfg, zeroPassSrc(), opts...)
		}},
		{"fix-perms", true, func(cfg *config.Config, opts ...Option) error { return FixPermsWithConfig(cfg, zeroPassSrc(), opts...) }},
		{"rotate-kek", true, func(cfg *config.Config, opts ...Option) error {
			return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc(), opts...)
		}},
		{"migrate-provider", true, func(cfg *config.Config, opts ...Option) error {
			return MigrateProviderWithConfig(cfg, MigrateOpts{ToType: "file", ToFilePath: keyFile}, true, zeroPassSrc(), zeroPassSrc(), opts...)
		}},
		{"migrate-provider cleanup", false, func(cfg *config.Config, opts ...Option) error {
			return MigrateProviderCleanupWithConfig(cfg, ".", false, true, opts...)
		}},
		{"auth-encryption enable", true, func(cfg *config.Config, opts ...Option) error {
			return EnableAuthEncryptionWithConfig(cfg, false, zeroPassSrc(), opts...)
		}},
		{"auth-encryption rotate", true, func(cfg *config.Config, opts ...Option) error {
			return RotateAuthEncryptionWithConfig(cfg, true, zeroPassSrc(), opts...)
		}},
		{"auth-encryption migrate", true, func(cfg *config.Config, opts ...Option) error {
			return MigrateAuthDataWithConfig(cfg, false, zeroPassSrc(), opts...)
		}},
	}
}

// keyDirSnapshot is the content of every file in the working directory except
// the database and the lock files.
func keyDirSnapshot(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || filepath.Ext(n) == ".lock" || strings.HasPrefix(n, testDBFile) {
			continue
		}
		b, err := os.ReadFile(n) // #nosec G304 -- t.TempDir() working directory
		if err != nil {
			t.Fatal(err)
		}
		info, _ := e.Info()
		out[n] = info.Mode().String() + " " + hex.EncodeToString(b)
	}
	return out
}

// TestWithAuditFirst_FailureChangesNothing: when the audit write refuses, the
// operation returns its error unchanged and no key file changes.
func TestWithAuditFirst_FailureChangesNothing(t *testing.T) {
	errOutage := errors.New("injected audit outage")
	for _, op := range auditFirstOps(t) {
		t.Run(op.name, func(t *testing.T) {
			chdirTemp(t)
			cfg, _, _ := rotateFixture(t)
			setNewPassphraseEnv(t, testNewPassphrase)
			if op.name == "migrate-provider cleanup" {
				if err := os.WriteFile("dek.key.migrate-backup.20260101T000000Z", []byte("old"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := keyDirSnapshot(t)
			calls := 0
			out, err := captureOutput(t, func() error {
				return op.run(cfg, WithAuditFirst(func() error { calls++; return errOutage }))
			})
			if !errors.Is(err, errOutage) {
				t.Fatalf("%s: err = %v, want the audit write's error; output:\n%s", op.name, err, out)
			}
			if calls != 1 {
				t.Fatalf("%s called the audit write %d times, want 1", op.name, calls)
			}
			after := keyDirSnapshot(t)
			if len(before) != len(after) {
				t.Fatalf("%s changed the key directory: before %d files, after %d", op.name, len(before), len(after))
			}
			for k, v := range before {
				if after[k] != v {
					t.Fatalf("%s changed %s although its audit write failed", op.name, k)
				}
			}
		})
	}
}

// TestWithAuditFirst_RefusalSkipsTheWrite: a wrong master passphrase is refused
// before the audit write, so a refused operation records nothing.
func TestWithAuditFirst_RefusalSkipsTheWrite(t *testing.T) {
	for _, op := range auditFirstOps(t) {
		if !op.passphraseChecked {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			chdirTemp(t)
			cfg, _, _ := rotateFixture(t)
			setNewPassphraseEnv(t, testNewPassphrase)
			setPassphraseEnv(t, testWrongPassphrase)
			calls := 0
			out, err := captureOutput(t, func() error {
				return op.run(cfg, WithAuditFirst(func() error { calls++; return nil }))
			})
			if err == nil {
				t.Fatalf("%s accepted a wrong passphrase; output:\n%s", op.name, out)
			}
			if calls != 0 {
				t.Fatalf("%s called the audit write before refusing (%v)", op.name, err)
			}
		})
	}
}

// TestWithAuditFirst_SuccessWritesOnce: every operation that succeeds has
// called the audit write exactly once, so the admin tree records the action
// before it happened.
func TestWithAuditFirst_SuccessWritesOnce(t *testing.T) {
	for _, op := range auditFirstOps(t) {
		t.Run(op.name, func(t *testing.T) {
			chdirTemp(t)
			cfg, _, _ := rotateFixture(t)
			setNewPassphraseEnv(t, testNewPassphrase)
			calls := 0
			out, err := captureOutput(t, func() error {
				return op.run(cfg, WithAuditFirst(func() error { calls++; return nil }))
			})
			if err != nil {
				t.Fatalf("%s: %v; output:\n%s", op.name, err, out)
			}
			if calls != 1 {
				t.Fatalf("%s succeeded after %d audit writes, want 1", op.name, calls)
			}
		})
	}
}
