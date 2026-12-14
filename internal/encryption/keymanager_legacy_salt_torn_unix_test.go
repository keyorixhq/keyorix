//go:build unix

package encryption

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The torn write runs in a child process (this test binary again): a lowered
// RLIMIT_FSIZE applies to every file the process writes, go test's own test log
// included, so it must not be set in the process that reports the results.
const envLegacySaltTornDir = "KEYORIX_TEST_LEGACY_SALT_TORN_DIR"

// TestKeyManager_NoProviderSalt_TornWriteNextStartRecovers (KEY-HYGIENE-TAILS-1
// item 1): KeyManager's no-provider branch writes the KEK salt on first run.
// The write stops after 7 bytes (file size limit, EFBIG: a real torn write of
// the write path, no seam). The salt path must then hold nothing, and the next
// Initialize writes the salt again and comes up. The in-place write this branch
// had (ensureSaltExists) left 7 bytes there, and every later start refused them
// as "invalid salt size".
func TestKeyManager_NoProviderSalt_TornWriteNextStartRecovers(t *testing.T) {
	if dir := os.Getenv(envLegacySaltTornDir); dir != "" {
		tornLegacySaltChild(t, dir)
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKeyManager_NoProviderSalt_TornWriteNextStartRecovers$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), envLegacySaltTornDir+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "first start refused:") {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if b, rerr := os.ReadFile(filepath.Join(dir, "kek.salt")); rerr == nil {
		t.Fatalf("the torn write left %d bytes at kek.salt", len(b))
	}
	km := NewKeyManager(dir, "dek.key", "kek.salt")
	if err := km.Initialize("legacy-salt-passphrase"); err != nil {
		t.Fatalf("the next start did not recover from the torn first salt write: %v", err)
	}
	salt, err := os.ReadFile(filepath.Join(dir, "kek.salt"))
	if err != nil || len(salt) != 32 {
		t.Fatalf("salt after recovery: %d bytes, err %v; want 32", len(salt), err)
	}
	again := NewKeyManager(dir, "dek.key", "kek.salt")
	if err := again.Initialize("legacy-salt-passphrase"); err != nil {
		t.Fatalf("a later start does not open the recovered key set: %v", err)
	}
}

// tornLegacySaltChild runs the first Initialize with RLIMIT_FSIZE at 7 bytes.
// SIGXFSZ is ignored (its default action kills the process), so the write
// returns EFBIG instead. The old limit is restored before the child returns
// (coverage files are written at exit).
func tornLegacySaltChild(t *testing.T, dir string) {
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 7, Max: old.Max}); err != nil {
		t.Fatalf("setrlimit: %v", err)
	}
	err := NewKeyManager(dir, "dek.key", "kek.salt").Initialize("legacy-salt-passphrase")
	if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); rerr != nil {
		t.Fatalf("restore rlimit: %v", rerr)
	}
	if err == nil {
		t.Fatal("the first start did not report the torn write")
	}
	t.Logf("first start refused: %v", err)
}
