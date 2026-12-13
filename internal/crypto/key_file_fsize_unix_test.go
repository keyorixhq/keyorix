//go:build unix

package crypto

import (
	"fmt"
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
const (
	envFsizeChildDir  = "KEYORIX_TEST_FSIZE_CHILD_DIR"
	envFsizeChildKind = "KEYORIX_TEST_FSIZE_CHILD_KIND"
)

// A function, not a package-level var (see firstRunKeyFiles): a var initializer
// runs in every test of the package and defeats the MQ testreach narrowing.
func tornWriteProviders() map[string]struct {
	file string
	mk   func(dir string) KeyProvider
} {
	return map[string]struct {
		file string
		mk   func(dir string) KeyProvider
	}{
		"kms": {"kek.kms", func(dir string) KeyProvider {
			return NewKMSKeyProvider(&fakeKMS{tag: "cmk-A"}, "aws-kms", dir, "kek.kms")
		}},
		"password": {"kek.salt", func(dir string) KeyProvider {
			return NewPasswordKeyProviderWithIterations("first-run-passphrase", dir, "kek.salt", 1000)
		}},
	}
}

// TestFirstRunKeyFile_TornWriteNextStartRecovers (KEY-HYGIENE-1 F10): the
// first write of the KMS-wrapped KEK or the KEK salt stops after 7 bytes (file
// size limit, EFBIG: a real torn write of the production write path, no seam).
// The final path must not hold those 7 bytes: the next start writes the file
// again and comes up, where an in-place write left a short file that every
// later start refused.
func TestFirstRunKeyFile_TornWriteNextStartRecovers(t *testing.T) {
	if dir := os.Getenv(envFsizeChildDir); dir != "" {
		tornFirstWriteChild(t, dir, os.Getenv(envFsizeChildKind))
		return
	}
	for _, kind := range []string{"kms", "password"} {
		t.Run(kind, func(t *testing.T) {
			kf := tornWriteProviders()[kind]
			dir := t.TempDir()
			// The child must write nothing but the key file under the 7-byte limit
			// (and print its verdict to stdout): no test log file, no coverage
			// counters, even when this run is itself a -cover or queue run.
			cmd := exec.Command(os.Args[0], "-test.run=^TestFirstRunKeyFile_TornWriteNextStartRecovers$", "-test.count=1", "-test.testlogfile=")
			cmd.Env = append(os.Environ(), envFsizeChildDir+"="+dir, envFsizeChildKind+"="+kind, "GOCOVERDIR=")
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "first start refused:") {
				t.Fatalf("child: %v\n%s", err, out)
			}
			if b, rerr := os.ReadFile(filepath.Join(dir, kf.file)); rerr == nil {
				t.Fatalf("the torn write left %d bytes at %s", len(b), kf.file)
			}
			if _, err := kf.mk(dir).KEK(); err != nil {
				t.Fatalf("the next start did not recover from the torn first write: %v", err)
			}
		})
	}
}

// tornFirstWriteChild runs the first start with RLIMIT_FSIZE at 7 bytes, set
// only around the KEK() call. SIGXFSZ is ignored (its default action kills the
// process), so the write returns EFBIG instead. The old limit is restored right
// after the call and the verdict goes to stdout with fmt.Println, not t.Logf,
// so nothing else the child writes can meet the 7-byte limit.
func tornFirstWriteChild(t *testing.T, dir, kind string) {
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 7, Max: old.Max}); err != nil {
		t.Fatalf("setrlimit: %v", err)
	}
	_, err := tornWriteProviders()[kind].mk(dir).KEK()
	if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); rerr != nil {
		t.Fatalf("restore rlimit: %v", rerr)
	}
	if err == nil {
		t.Fatal("the first start did not report the torn write")
	}
	fmt.Println("first start refused:", err)
}
