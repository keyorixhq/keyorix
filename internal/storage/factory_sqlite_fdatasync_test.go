// factory_sqlite_fdatasync_test.go — database.fdatasync (default on, SQLite only).
//
// The switch is process-wide state inside modernc.org/sqlite, so every test
// here restores the previous setting. None of them use t.Parallel for the same
// reason.
//
// What this does NOT cover: that a commit really issues fdatasync(2) instead of
// fsync(2) (the library's own fdatasync_test.go and the power-cut script under
// scripts/powercut own that), or durability across power loss. A real seccomp
// filter is exercised in factory_sqlite_fdatasync_seccomp_linux_test.go.
package storage

import (
	"bytes"
	"errors"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	msqlite "modernc.org/sqlite"
)

// restoreFdatasync puts the process-wide setting back after the test.
func restoreFdatasync(t *testing.T) {
	t.Helper()
	prev := msqlite.FdatasyncEnabled()
	t.Cleanup(func() {
		if _, err := msqlite.Fdatasync(prev); err != nil && !errors.Is(err, msqlite.ErrFdatasyncUnavailable) {
			t.Errorf("restoring fdatasync=%v: %v", prev, err)
		}
	})
}

// fdatasyncSupported reports whether this platform's driver honours the switch.
func fdatasyncSupported() bool {
	switch runtime.GOOS {
	case "linux", "freebsd", "illumos", "netbsd":
		return true
	}
	return false
}

func TestCreateLocalStorage_Fdatasync_ExplicitTrueEnablesWhereSupported(t *testing.T) {
	if !fdatasyncSupported() {
		t.Skipf("driver does not honour fdatasync on %s; the unavailable path is covered by _UnavailablePlatform", runtime.GOOS)
	}
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	restoreFdatasync(t)
	_, _ = msqlite.Fdatasync(false)

	bootLocal(t, localConfigFromYAML(t, "    fdatasync: true\n"))

	assert.True(t, msqlite.FdatasyncEnabled(), "database.fdatasync: true must switch SQLite to fdatasync")
}

// TestCreateLocalStorage_Fdatasync_UnavailablePlatform simulates macOS/Windows
// through the seam: startup succeeds either way, an explicit true logs exactly
// one warning, and the default logs none.
func TestCreateLocalStorage_Fdatasync_UnavailablePlatform(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		warnings   int
	}{
		{"default", "    path: x\n", 0},
		{"explicit_true", "    fdatasync: true\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, i18n.InitializeForTesting())
			defer i18n.ResetForTesting()

			calls := 0
			prevSeam := sqliteFdatasync
			sqliteFdatasync = func(bool) (bool, error) {
				calls++
				return false, msqlite.ErrFdatasyncUnavailable
			}
			t.Cleanup(func() { sqliteFdatasync = prevSeam })
			buf := captureFdatasyncLog(t)

			bootLocal(t, localConfigFromYAML(t, tc.yaml))

			assert.Equal(t, 1, calls, "the switch is requested exactly once per boot")
			assert.Equal(t, tc.warnings, bytes.Count(buf.Bytes(), []byte(unavailableWarning)),
				"unavailable platform: warn only when the operator set the key")
		})
	}
}

// TestCreateLocalStorage_Fdatasync_ProbeRefusedKeepsFsync simulates a syscall
// filter that refuses fdatasync: the process must stay on fsync, never ask the
// driver for fdatasync, boot, and say why once.
func TestCreateLocalStorage_Fdatasync_ProbeRefusedKeepsFsync(t *testing.T) {
	for _, tc := range []struct{ name, yaml string }{
		{"default", "    path: x\n"},
		{"explicit_true", "    fdatasync: true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, i18n.InitializeForTesting())
			defer i18n.ResetForTesting()
			restoreFdatasync(t)
			_, _ = msqlite.Fdatasync(false)
			calls := recordFdatasyncSeam(t)
			probeDirs := []string{}
			prevProbe := fdatasyncProbe
			fdatasyncProbe = func(dir string) error {
				probeDirs = append(probeDirs, dir)
				return errors.New("fdatasync: operation not permitted")
			}
			t.Cleanup(func() { fdatasyncProbe = prevProbe })
			buf := captureFdatasyncLog(t)

			cfg := localConfigFromYAML(t, tc.yaml)
			bootLocal(t, cfg)

			assert.Equal(t, []string{filepath.Dir(cfg.Storage.Database.Path)}, probeDirs, "one probe, next to the database")
			assert.NotContains(t, *calls, true, "a refused probe must never switch the driver to fdatasync")
			assert.False(t, msqlite.FdatasyncEnabled())
			assert.Equal(t, 1, bytes.Count(buf.Bytes(), []byte("fdatasync(2) on a probe file failed")), "one warning")
		})
	}
}

// TestCreateLocalStorage_Fdatasync_ExplicitFalseSkipsProbe: an operator who
// chose fsync gets no probe file and no fdatasync call at all.
func TestCreateLocalStorage_Fdatasync_ExplicitFalseSkipsProbe(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	restoreFdatasync(t)
	probed := false
	prevProbe := fdatasyncProbe
	fdatasyncProbe = func(string) error { probed = true; return nil }
	t.Cleanup(func() { fdatasyncProbe = prevProbe })

	bootLocal(t, localConfigFromYAML(t, "    fdatasync: false\n"))

	assert.False(t, probed, "database.fdatasync: false must not probe")
}

// TestCreateStorage_Fdatasync_PostgresUntouched asserts the option never
// reaches the PostgreSQL path, neither the default nor an explicit true: the
// seams must not be called. The DSN points at a closed local port, so the
// boot is expected to fail; only the seams matter here.
func TestCreateStorage_Fdatasync_PostgresUntouched(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	// Reserve a port, then close it, so the connection is refused fast.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	called := false
	prevSeam := sqliteFdatasync
	sqliteFdatasync = func(bool) (bool, error) {
		called = true
		return false, nil
	}
	t.Cleanup(func() { sqliteFdatasync = prevSeam })
	prevProbe := fdatasyncProbe
	fdatasyncProbe = func(string) error { called = true; return nil }
	t.Cleanup(func() { fdatasyncProbe = prevProbe })

	for _, v := range []*bool{nil, config.BoolPtr(true)} {
		cfg := &config.Config{}
		cfg.Storage.Type = "postgres"
		cfg.Storage.Database.DSN = "host=127.0.0.1 port=" + strconv.Itoa(port) + " user=x dbname=x sslmode=disable connect_timeout=2"
		cfg.Storage.Database.Fdatasync = v

		_, err = NewStorageFactory().CreateStorage(cfg)
		require.Error(t, err, "precondition: nothing listens on the port, so the Postgres boot must fail")
	}

	assert.False(t, called, "database.fdatasync must not be applied on the PostgreSQL path")
}
