//go:build unix

package admin

// create_private_file_unix_test.go (KEY-LOCK-TAILS-1 item 2): init's and
// generate-secrets' secret files are written atomically, and an empty file an
// interrupted earlier run left is replaced instead of kept.

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/keyorixhq/keyorix/internal/crypto"
)

// The torn write runs in a child process (this test binary again): a lowered
// RLIMIT_FSIZE applies to every file the process writes, go test's own test
// log included, so it must not be set in the process that reports the results.
const envPrivateFileTornPath = "KEYORIX_TEST_PRIVATE_FILE_TORN_PATH"

// TestCreatePrivateFile_TornWriteLeavesNoFile: the write stops after 7 bytes
// (file size limit, EFBIG: a real torn write of the write path, no seam). The
// target must then not exist, so the next run creates it in full. The in-place
// O_EXCL write left the 7 bytes at the target, which every later run kept.
func TestCreatePrivateFile_TornWriteLeavesNoFile(t *testing.T) {
	if path := os.Getenv(envPrivateFileTornPath); path != "" {
		tornPrivateFileChild(t, path)
		return
	}
	path := filepath.Join(t.TempDir(), "secrets", "master_password")
	cmd := exec.Command(os.Args[0], "-test.run=^TestCreatePrivateFile_TornWriteLeavesNoFile$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), envPrivateFileTornPath+"="+path)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "torn write refused:") {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if b, rerr := os.ReadFile(path); rerr == nil {
		t.Fatalf("the torn write left %d bytes at %s", len(b), path)
	}
	want := []byte(strings.Repeat("p", 64) + "\n")
	if err := createPrivateFile(path, want); err != nil {
		t.Fatalf("the next run did not create the file: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("after the next run: %q, %v", got, err)
	}
	assertNoStagingFile(t, path)
}

// tornPrivateFileChild runs createPrivateFile with RLIMIT_FSIZE at 7 bytes.
// SIGXFSZ is ignored (its default action kills the process), so the write
// returns EFBIG instead. The old limit is restored before the child returns.
func tornPrivateFileChild(t *testing.T, path string) {
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 7, Max: old.Max}); err != nil {
		t.Fatalf("setrlimit: %v", err)
	}
	err := createPrivateFile(path, []byte(strings.Repeat("p", 64)+"\n"))
	if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); rerr != nil {
		t.Fatalf("restore rlimit: %v", rerr)
	}
	if err == nil {
		t.Fatal("createPrivateFile did not report the torn write")
	}
	t.Logf("torn write refused: %v", err)
}

func assertNoStagingFile(t *testing.T, path string) {
	t.Helper()
	stage := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".partial")
	if _, err := os.Lstat(stage); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("staging file %s left behind: %v", stage, err)
	}
}

// TestCreatePrivateFile_NeverOverwritesAndReplacesAStaleStage: an existing
// target is never replaced (the link refuses it), and a staging file a crash
// left is replaced, never read as the file, and gone afterwards.
func TestCreatePrivateFile_NeverOverwritesAndReplacesAStaleStage(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, path := range []string{"metrics_token", filepath.Join("secrets", "token"), filepath.Join(t.TempDir(), "abs_token")} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			stage := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".partial")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stage, []byte("torn"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := createPrivateFile(path, []byte("first\n")); err != nil {
				t.Fatalf("create beside a stale staging file: %v", err)
			}
			assertNoStagingFile(t, path)
			if err := createPrivateFile(path, []byte("second\n")); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("second create over an existing file: want ErrExist, got %v", err)
			}
			if got, _ := os.ReadFile(path); string(got) != "first\n" {
				t.Fatalf("existing file changed to %q", got)
			}
			assertNoStagingFile(t, path)
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("mode: %v, %v; want 0600", info, err)
			}
		})
	}
}

// TestGenerateSecrets_ReplacesAnEmptyLeftover: an empty master_password (what a
// power loss right after the old O_EXCL create left) is replaced with a usable
// one; the readers refuse an empty file, so keeping it left a server that
// would not start.
func TestGenerateSecrets_ReplacesAnEmptyLeftover(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("secrets", 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("secrets", "master_password")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := runGenerateSecretsCaptured(t)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "replacing") || strings.Contains(out, "kept") {
		t.Errorf("want a 'replacing' line for the empty file and no 'kept':\n%s", out)
	}
	got, err := crypto.ResolvePassphrase(crypto.PassphraseSource{FilePath: path}, "UNSET_FOR_TEST")
	if err != nil || len(got) == 0 {
		t.Fatalf("master_password after the run is not usable: %d bytes, %v", len(got), err)
	}
	assertNoValueIn(t, out, "master_password", string(got))
}

// TestInitSecureFiles_ReplaceEmptyLeftovers: init's metrics token and
// self-signed TLS pair, each left empty by an interrupted earlier run, are
// generated again instead of kept.
func TestInitSecureFiles_ReplaceEmptyLeftovers(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("tls", 0o700); err != nil {
		t.Fatal(err)
	}
	files := []string{"metrics_token", filepath.Join("tls", "server.crt"), filepath.Join("tls", "server.key")}
	for _, f := range files {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureMetricsToken(files[0]); err != nil {
		t.Fatalf("metrics token: %v", err)
	}
	if err := ensureSelfSignedCert(files[1], files[2], nil); err != nil {
		t.Fatalf("TLS pair: %v", err)
	}
	for _, f := range files {
		if info, err := os.Stat(f); err != nil || info.Size() == 0 {
			t.Errorf("%s is still empty after init: %v", f, err)
		}
	}
}
