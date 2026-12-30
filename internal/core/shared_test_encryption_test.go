package core

import (
	"os"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

var (
	sharedTestEncMu sync.Mutex
	sharedTestEnc   = map[string]*encryption.Service{}
)

// sharedTestEncryption returns one real key service per passphrase for the whole
// test binary. Initialize runs a full PBKDF2 derivation (600,000 rounds, about a
// second), and the builders that call it once per test world were the largest
// single cost of this package (CORE-TESTCOST-2 report, item 4: about 16 % of the
// sampled CPU). The service holds no clock, credential or audit state: the core
// only encrypts and decrypts through it, and the database it wrote to belongs to
// each world alone. Use it only where the test does not read the key files or
// rotate keys; a test that needs its own DEK, or opens key files, builds its own
// service with encryption.NewService as before.
//
// The key directory is removed right after Initialize: nothing reads it again
// (EncryptSecret* and DecryptSecret* take only the in-memory keys).
func sharedTestEncryption(t testing.TB, passphrase string) *encryption.Service {
	t.Helper()
	sharedTestEncMu.Lock()
	defer sharedTestEncMu.Unlock()
	if enc, ok := sharedTestEnc[passphrase]; ok {
		return enc
	}
	dir, err := os.MkdirTemp("", "kx-shared-enc-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir)
	if err := enc.Initialize(passphrase); err != nil {
		t.Fatalf("encryption.Initialize: %v", err)
	}
	sharedTestEnc[passphrase] = enc
	return enc
}
