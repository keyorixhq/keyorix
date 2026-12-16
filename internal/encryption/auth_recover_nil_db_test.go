package encryption

// auth_recover_nil_db_test.go (KEY-HYGIENE-TAILS-2 item 1): an AuthEncryption
// built without a database refuses rotation recovery instead of taking the
// remote-storage branch, which deletes dek.key.pending.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// A pending DEK beside a handler with no database must survive recovery and
// the call must fail: without the redo marker nothing can tell a pre-commit
// leftover from the only copy of a committed sweep's DEK.
func TestAuthEncryptionRecoverInterruptedRotation_NilDBKeepsPendingDEK(t *testing.T) {
	_, dir := newTestService(t, "auth-recover-nil-db")
	ae := NewAuthEncryption(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir, nil)
	defer ae.Shutdown()
	pending := filepath.Join(dir, "dek.key.pending")
	if err := os.WriteFile(pending, []byte("pending DEK stand-in"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := ae.RecoverInterruptedRotation()
	if _, statErr := os.Lstat(pending); statErr != nil {
		t.Fatalf("recovery without a database deleted dek.key.pending (returned %v): %v", err, statErr)
	}
	if !errors.Is(err, ErrRecoveryNeedsDatabase) {
		t.Fatalf("recovery without a database: want ErrRecoveryNeedsDatabase, got %v", err)
	}
}
