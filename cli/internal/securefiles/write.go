package securefiles

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// CreateFile writes data to a NEW file at dir/name. It refuses to write through a
// symlink at name (O_NOFOLLOW via SecureOpenBeneath) and refuses to overwrite a
// pre-existing path (O_EXCL). This is the default, safe mode for an operator-supplied
// output path (compliance export/inventory/controls --csv, trust keygen) that might
// otherwise be reused by mistake.
func CreateFile(dir, name string, data []byte, perm os.FileMode) error {
	return writeFile(dir, name, data, perm, unix.O_CREAT|unix.O_EXCL, false)
}

// CreateFileSync writes like CreateFile but fsyncs before returning, for
// durability-critical material created for the first time (e.g. a freshly generated
// signing key from `trust keygen`) whose loss on power failure would be unrecoverable.
func CreateFileSync(dir, name string, data []byte, perm os.FileMode) error {
	return writeFile(dir, name, data, perm, unix.O_CREAT|unix.O_EXCL, true)
}

// WriteFile writes data to dir/name, creating it if absent or truncating it if present.
// This is the explicit opt-in mode (--force) for a scheduled or CI run that reuses a
// fixed output path. Symlink protection is unchanged from CreateFile; only the
// overwrite refusal is relaxed.
func WriteFile(dir, name string, data []byte, perm os.FileMode) error {
	return writeFile(dir, name, data, perm, unix.O_CREAT|unix.O_TRUNC, false)
}

func writeFile(dir, name string, data []byte, perm os.FileMode, extraFlags int, sync bool) error {
	path := filepath.Join(dir, name)
	f, err := SecureOpenBeneath(dir, name, unix.O_WRONLY|extraFlags, perm)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	// O_TRUNC keeps a pre-existing file's mode, and O_CREAT's mode argument is masked
	// by umask, so set the intended permissions explicitly either way.
	if cerr := f.Chmod(perm); cerr != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %s: %w", path, cerr)
	}
	if _, werr := f.Write(data); werr != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", path, werr)
	}
	if sync {
		if serr := f.Sync(); serr != nil {
			_ = f.Close()
			return fmt.Errorf("sync %s: %w", path, serr)
		}
	}
	return f.Close()
}

// ReplaceFile atomically replaces (or creates) dir/name with data. The bytes go to a
// fresh O_EXCL|O_NOFOLLOW temp file in the SAME directory (mode perm, fsynced) which
// is then renamed over the target, so a failure at any point leaves an existing target
// untouched: it is never truncated before the new content is complete. Like WriteFile
// it refuses a symlink at name (checked with fstatat(AT_SYMLINK_NOFOLLOW) on the
// directory fd before the rename, since rename(2) would otherwise replace the link
// itself). Used for --force output paths, after the caller validated data.
//
// Not covered: a non-regular existing target (a FIFO or directory) is replaced or
// refused by rename(2) rather than opened as WriteFile would; and a symlink planted
// between the check and the rename is replaced, not followed (the link, never its
// target, is what rename touches).
func ReplaceFile(dir, name string, data []byte, perm os.FileMode) error {
	path := filepath.Join(dir, name)
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, os.PathSeparator) {
		return fmt.Errorf("access denied: invalid file name %q", name)
	}
	dirFd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open base directory %q: %w", dir, err)
	}
	defer func() { _ = unix.Close(dirFd) }()

	var st unix.Stat_t
	switch serr := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case serr == nil:
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return fmt.Errorf("access denied: %q is a symlink", path)
		}
	case !errors.Is(serr, unix.ENOENT):
		return fmt.Errorf("stat %s: %w", path, serr)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("temp name: %w", err)
	}
	tmpName := "." + name + ".tmp-" + hex.EncodeToString(rnd[:])
	fd, err := unix.Openat(dirFd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, uint32(perm))
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir, tmpName))
	fail := func(werr error) error {
		_ = f.Close()
		_ = unix.Unlinkat(dirFd, tmpName, 0)
		return werr
	}
	if cerr := f.Chmod(perm); cerr != nil {
		return fail(fmt.Errorf("chmod %s: %w", path, cerr))
	}
	if _, werr := f.Write(data); werr != nil {
		return fail(fmt.Errorf("write %s: %w", path, werr))
	}
	if serr := f.Sync(); serr != nil {
		return fail(fmt.Errorf("sync %s: %w", path, serr))
	}
	if cerr := f.Close(); cerr != nil {
		_ = unix.Unlinkat(dirFd, tmpName, 0)
		return fmt.Errorf("close %s: %w", path, cerr)
	}
	if rerr := unix.Renameat(dirFd, tmpName, dirFd, name); rerr != nil {
		_ = unix.Unlinkat(dirFd, tmpName, 0)
		return fmt.Errorf("replace %s: %w", path, rerr)
	}
	return nil
}
