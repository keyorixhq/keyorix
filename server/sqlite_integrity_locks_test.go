//go:build unix

package main

import (
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/server/middleware"
)

// lockChildEnv gates TestSQLiteLockChild: set, it is the child process of
// TestRunSQLiteIntegrityCheck_KeepsTheProcessSQLiteLocks and not a test.
const lockChildEnv = "KEYORIX_TEST_SQLITE_LOCK_CHILD_DB"

const (
	sqliteSharedFirst = 0x40000000 + 2 // SQLite's PENDING_BYTE + 2: first byte of the SHARED lock range
	sqliteSharedSize  = 510            // SHARED_SIZE
)

// TestSQLiteLockChild is another process looking at the live file: it tries to
// take a write lock on the range where SQLite keeps its SHARED locks on the
// main file, which fails while some process still holds a SHARED lock there
// (the way any SQLite client that wants the exclusive lock would be kept out).
// It prints "child: held" or "child: free" and exits; it is a no-op in a normal
// test run.
func TestSQLiteLockChild(t *testing.T) {
	path := os.Getenv(lockChildEnv)
	if path == "" {
		t.Skip("helper process of TestRunSQLiteIntegrityCheck_KeepsTheProcessSQLiteLocks")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- a test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	fl := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: sqliteSharedFirst, Len: sqliteSharedSize}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &fl); err != nil {
		os.Stdout.WriteString("child: held\n") //nolint:errcheck
		return
	}
	os.Stdout.WriteString("child: free\n") //nolint:errcheck
}

// sharedLockHeld asks a child process whether anything still holds SQLite's
// SHARED lock on the main file at path.
func sharedLockHeld(t *testing.T, path string) bool {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSQLiteLockChild$", "-test.v")
	cmd.Env = append(os.Environ(), lockChildEnv+"="+path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	switch {
	case strings.Contains(string(out), "child: held"):
		return true
	case strings.Contains(string(out), "child: free"):
		return false
	}
	t.Fatalf("child printed no result:\n%s", out)
	return false
}

// The check runs inside the server process, next to the server's own SQLite
// connections. Closing any other descriptor of the main file there (an
// os.Open/Close pre-read) drops all of the process's POSIX fcntl locks on it,
// including the SHARED lock the server's WAL-mode connections hold. Another
// process can then switch the live database out of WAL mode, after which the
// server's acknowledged writes are invisible to other processes
// (https://www.sqlite.org/howtocorrupt.html, section 2.2). So the server's
// check must not read the main file itself.
func TestRunSQLiteIntegrityCheck_KeepsTheProcessSQLiteLocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	// The server's own connection: WAL, one connection, one write.
	server, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close() //nolint:errcheck
	server.SetMaxOpenConns(1)
	for _, q := range []string{"CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)", "INSERT INTO t(v) VALUES ('acknowledged')"} {
		if _, err := server.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if !sharedLockHeld(t, path) {
		t.Fatal("control: before the check, the server's connection should hold SQLite's SHARED lock on the file")
	}

	opt := sqliteServerIntegrityOptions()
	opt.Pause = time.Millisecond
	var l logCapture
	if got := runSQLiteIntegrityCheck(t.Context(), path, opt, l.logf); got != middleware.SchedulerSuccess {
		t.Fatalf("outcome %s, want success\n%s", got, l.all())
	}
	if !sharedLockHeld(t, path) {
		t.Fatalf("the check dropped the server's SQLite SHARED lock on the main file\n%s", l.all())
	}
	if !strings.Contains(l.all(), "not reading the file first (server process: SQLite file locks)") {
		t.Fatalf("log does not say the file was not pre-read:\n%s", l.all())
	}
}

// Only the server skips the pre-read: the option is off by default, so
// `admin validate` (no other SQLite connection in its process) keeps it.
func TestSQLiteServerIntegrityOptions_OnlyTheServerSkipsThePreRead(t *testing.T) {
	if !sqliteServerIntegrityOptions().NoPreRead {
		t.Fatal("the server's options must set NoPreRead")
	}
}
