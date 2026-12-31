//go:build !linux

package fdatasyncprobe

// Probe is a no-op off Linux: macOS and Windows never switch (the
// driver reports ErrFdatasyncUnavailable), OpenBSD maps fdatasync to fsync,
// and FreeBSD, illumos and NetBSD have no per-syscall filter that could allow
// fsync and refuse fdatasync.
func Probe(string) error { return nil }
