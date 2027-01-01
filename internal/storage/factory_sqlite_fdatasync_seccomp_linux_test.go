//go:build linux

// factory_sqlite_fdatasync_seccomp_linux_test.go — the start-up probe against a
// real seccomp filter that allows fsync and refuses fdatasync.
//
// A seccomp filter cannot be removed once installed, so each case re-runs this
// test binary as a child process, installs the filter there and reports back
// through the exit status and stderr. The parent asserts on both.
//
// What this does NOT cover: a filter whose action kills the process (the probe
// then kills it at start-up, which is the intent, but is not asserted here), and
// architectures other than the one the test runs on.
package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	msqlite "modernc.org/sqlite"
)

const seccompChildEnv = "KEYORIX_TEST_FDATASYNC_SECCOMP_CHILD"

// installFdatasyncFilter makes every thread of this process answer fdatasync(2)
// with errno and allow every other system call, fsync included.
func installFdatasyncFilter(errno unix.Errno) error {
	prog := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: unix.SYS_FDATASYNC},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(errno)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog))); e != 0 {
		return fmt.Errorf("seccomp(SET_MODE_FILTER, TSYNC): %w", e)
	}
	return nil
}

// seccompChild is the child's side. Modes:
//
//	probe-<errno>: filter on, boot storage with the default config, commit a
//	               row. Must boot, stay on fsync and commit.
//	forced-<errno>: filter on, switch the driver to fdatasync by hand (no
//	               probe), commit a row. Must FAIL: proves the filter is real
//	               and that without the probe the default would break commits.
func seccompChild(mode string) error {
	var errno unix.Errno
	var forced bool
	switch mode {
	case "probe-EPERM":
		errno = unix.EPERM
	case "probe-ENOSYS":
		errno = unix.ENOSYS
	case "forced-EPERM":
		errno, forced = unix.EPERM, true
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	if err := i18n.InitializeForTesting(); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "kx-fdatasync-seccomp-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := installFdatasyncFilter(errno); err != nil {
		return fmt.Errorf("SKIP: %w", err)
	}
	f, err := os.CreateTemp(dir, "check")
	if err != nil {
		return err
	}
	if err := unix.Fdatasync(int(f.Fd())); !errors.Is(err, errno) {
		return fmt.Errorf("precondition: filter installed but fdatasync returned %v, want %v", err, errno)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("precondition: the filter must allow fsync: %w", err)
	}
	_ = f.Close()

	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = filepath.Join(dir, "secrets.db")
	if forced {
		cfg.Storage.Database.Fdatasync = config.BoolPtr(false)
	}
	st, err := NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		return fmt.Errorf("boot: %w", err)
	}
	if forced {
		if _, err := msqlite.Fdatasync(true); err != nil {
			return err
		}
	} else if msqlite.FdatasyncEnabled() {
		return errors.New("probe refused but SQLite was switched to fdatasync")
	}
	name := "seccomp-" + mode
	_, err = st.CreateUser(context.Background(), &models.User{Username: name, UsernameFolded: name, Email: name + "@x.io", EmailFolded: name + "@x.io", IsActive: true})
	if forced {
		if err == nil {
			return errors.New("commit succeeded with fdatasync forced under a filter that refuses it: the filter is not in effect")
		}
		fmt.Fprintf(os.Stderr, "forced commit failed as expected: %v\n", err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("commit on fsync under the filter: %w", err)
	}
	return nil
}

func TestCreateLocalStorage_Fdatasync_SeccompFilterRefusesFdatasync(t *testing.T) {
	if mode := os.Getenv(seccompChildEnv); mode != "" {
		if err := seccompChild(mode); err != nil {
			fmt.Fprintln(os.Stderr, "CHILD:", err)
			os.Exit(3)
		}
		os.Exit(0)
	}
	for _, mode := range []string{"probe-EPERM", "probe-ENOSYS", "forced-EPERM"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run", "^TestCreateLocalStorage_Fdatasync_SeccompFilterRefusesFdatasync$") // #nosec G204 -- re-runs this test binary
			cmd.Env = append(os.Environ(), seccompChildEnv+"="+mode)
			out, err := cmd.CombinedOutput()
			if err != nil && strings.Contains(string(out), "CHILD: SKIP:") {
				t.Skipf("cannot install a seccomp filter here: %s", out)
			}
			require.NoError(t, err, "child output:\n%s", out)
			if mode == "forced-EPERM" {
				require.Contains(t, string(out), "forced commit failed as expected")
				return
			}
			require.Contains(t, string(out), "fdatasync(2) on a probe file failed", "the probe must say why it keeps fsync")
		})
	}
}
