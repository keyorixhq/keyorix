//go:build unix

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// OCT-2 P01 asked for the guarded open on the config path. Load already reads the file through
// securefiles.SafeReadFile (O_NOFOLLOW walk, O_NONBLOCK, regular-file check), since 185ed38ea;
// resolveConfigRelativePath itself opens nothing. These pin that guard at the Load boundary so
// swapping it for a plain os.ReadFile goes red: a FIFO at the config path must be refused
// without blocking, and a config reached through a symlink must be refused.
func TestLoadRefusesUnsafeConfigFile(t *testing.T) {
	t.Run("fifo is refused without blocking", func(t *testing.T) {
		dir := t.TempDir()
		fifo := filepath.Join(dir, "keyorix.yaml")
		if err := unix.Mkfifo(fifo, 0o600); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		done := make(chan error, 1)
		go func() { _, err := Load(fifo); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("Load accepted a FIFO as the config file")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Load blocked on a FIFO config path")
		}
	})

	t.Run("symlinked config is refused", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		target := filepath.Join(outside, "real.yaml")
		if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "keyorix.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(link); err == nil {
			t.Fatal("Load followed a symlink at the config path")
		}
	})
}
