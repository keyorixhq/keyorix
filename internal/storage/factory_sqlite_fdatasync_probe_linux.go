//go:build linux

package storage

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// probeFdatasync issues one fdatasync(2) on a fresh one-byte file in dir (the
// system temporary directory when dir is "" or not writable) and removes it. A
// seccomp filter that answers fdatasync with EPERM or ENOSYS makes it return
// that error, before SQLite has been switched to the call. A filter whose
// action kills the process kills it here, at start-up, instead of at the first
// commit. Linux only: the other platforms where the driver switches have no
// per-syscall filter that could allow fsync and refuse fdatasync.
func probeFdatasync(dir string) error {
	f, err := os.CreateTemp(dir, ".keyorix-fdatasync-probe-*")
	if err != nil && dir != "" {
		f, err = os.CreateTemp("", ".keyorix-fdatasync-probe-*")
	}
	if err != nil {
		return fmt.Errorf("creating the probe file: %w", err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if _, err := f.Write([]byte{0}); err != nil {
		return fmt.Errorf("writing the probe file: %w", err)
	}
	if err := unix.Fdatasync(int(f.Fd())); err != nil { // #nosec G115 -- a file descriptor fits in int
		return fmt.Errorf("fdatasync: %w", err)
	}
	return nil
}
