// admin_recovery_key_noterminal_integration_test.go drives the real binary's
// `admin recovery-key rotate` without a terminal (ADR-108 Amendment 1, "Without
// a terminal", finding F1): the key is never stored and then printed. Every
// install here is a throwaway one in t.TempDir().
package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
)

var (
	// A run of dash-joined 5-symbol groups (the printed and the sheet form), or
	// the 52 symbols with nothing between them.
	anyRecoveryKeyForm = regexp.MustCompile(`[A-HJ-NP-Z2-9]{5}(-[A-HJ-NP-Z2-9]{5}){3,}|[A-HJ-NP-Z2-9]{52}`)
	generationInOutput = regexp.MustCompile(`generation (\d+)`)
	sheetKeyLines      = regexp.MustCompile(`Recovery key:\n\s+(\S+)\n\s+(\S+)\n`)
)

// noTerminalInstall is an initialised, migrated SQLite install.
func noTerminalInstall(t *testing.T) (bin, dir string, env []string) {
	t.Helper()
	bin = buildServerBinary(t)
	dir = t.TempDir()
	env = baseEnv(dir)
	if out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin init failed: %v\n%s", err, out)
	}
	if out, err := runAdmin(t, bin, dir, env, "migrate", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin migrate failed: %v\n%s", err, out)
	}
	return bin, dir, env
}

// rotateToRecipient rotates with --recipient/--output, the one form that is
// allowed without a terminal both before and after the non-terminal rule, and
// returns the generation it reports. Two calls around a run under test show
// whether that run moved the generation.
func rotateToRecipient(t *testing.T, bin, dir string, env []string) int {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("age identity: %v", err)
	}
	out, err := runAdmin(t, bin, dir, env, "recovery-key", "rotate", "--config", "./keyorix.yaml",
		"--recipient", id.Recipient().String(), "--output", filepath.Join(t.TempDir(), "key.age"))
	if err != nil {
		t.Fatalf("recovery-key rotate --recipient --output failed: %v\n%s", err, out)
	}
	m := generationInOutput.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no generation in the output:\n%s", out)
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// rotateToSheet rotates with --recovery-key-file, the plaintext form a test
// without a terminal uses, and returns the command's output and the key read
// back from the sheet (one line, the form recover-admin reads from stdin). The
// sheet is written outside the install directory, as the command requires.
func rotateToSheet(t *testing.T, bin, dir string, env []string) (out, key string, err error) {
	t.Helper()
	sheet := filepath.Join(t.TempDir(), "recovery-sheet.txt")
	out, err = runAdmin(t, bin, dir, env, "recovery-key", "rotate", "--config", "./keyorix.yaml", "--recovery-key-file", sheet)
	if err != nil {
		return out, "", err
	}
	requireNoKey(t, "the output of rotate --recovery-key-file", out)
	body, rerr := os.ReadFile(sheet) // #nosec G304 -- test file
	if rerr != nil {
		t.Fatalf("read the recovery sheet: %v", rerr)
	}
	m := sheetKeyLines.FindSubmatch(body)
	if m == nil {
		t.Fatal("no recovery key in the sheet")
	}
	return out, string(m[1]) + string(m[2]), nil
}

// rotateSplit runs rotate with stdout and stderr on separate pipes.
func rotateSplit(bin, dir string, env []string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command(bin, append([]string{"admin", "recovery-key", "rotate", "--config", "./keyorix.yaml"}, args...)...) // #nosec G204 -- the binary this test built
	cmd.Dir, cmd.Env = dir, env
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return o.String(), e.String(), err
}

// rotateStdoutClosed runs rotate with file descriptor 1 closed.
func rotateStdoutClosed(bin, dir string, env []string, args ...string) (stderr string, err error) {
	argv := append([]string{"-c", `exec "$0" "$@" >&-`, bin, "admin", "recovery-key", "rotate", "--config", "./keyorix.yaml"}, args...)
	cmd := exec.Command("/bin/sh", argv...) // #nosec G204 -- the binary this test built
	cmd.Dir, cmd.Env = dir, env
	var e bytes.Buffer
	cmd.Stderr = &e
	err = cmd.Run()
	return e.String(), err
}

func requireNoKey(t *testing.T, what, text string) {
	t.Helper()
	if m := anyRecoveryKeyForm.FindString(text); m != "" {
		t.Fatalf("%s carries a recovery key (%d characters matched)", what, len(m))
	}
}

// Red on main: exit 0, the key on stdout, and the generation moved.
func TestAdminRecoveryKey_NoTerminal_StdoutPipe_RefusedNothingStored(t *testing.T) {
	bin, dir, env := noTerminalInstall(t)
	before := rotateToRecipient(t, bin, dir, env)

	stdout, stderr, err := rotateSplit(bin, dir, env)
	requireNoKey(t, "stdout", stdout)
	requireNoKey(t, "stderr", stderr)
	if err == nil {
		t.Fatalf("rotate into a pipe succeeded; stdout:\n%s", stdout)
	}
	if !strings.Contains(stderr, "no terminal, so the key would land in a log or a pipe") ||
		!strings.Contains(stderr, "--recovery-key-file <path>") || !strings.Contains(stderr, "--recipient <age1pq1...>") {
		t.Errorf("the refusal does not name the two ways out:\n%s", stderr)
	}
	if after := rotateToRecipient(t, bin, dir, env); after != before+1 {
		t.Fatalf("the refused rotate moved the generation: %d before, %d on the next rotate (want %d)", before, after, before+1)
	}
}

// Red on main: exit 0 and the generation moved, with the key written nowhere.
func TestAdminRecoveryKey_NoTerminal_StdoutClosed_RefusedNothingStored(t *testing.T) {
	bin, dir, env := noTerminalInstall(t)
	before := rotateToRecipient(t, bin, dir, env)

	stderr, err := rotateStdoutClosed(bin, dir, env)
	requireNoKey(t, "stderr", stderr)
	if err == nil {
		t.Fatal("rotate with stdout closed succeeded")
	}
	if after := rotateToRecipient(t, bin, dir, env); after != before+1 {
		t.Fatalf("the refused rotate moved the generation: %d before, %d on the next rotate (want %d)", before, after, before+1)
	}
}

// With --recipient and no --output the encrypted key goes to stdout. Closed, or
// a pipe nobody reads: the key was not delivered, so nothing is stored.
// Red on main: the verifier was stored before the first write to stdout.
func TestAdminRecoveryKey_NoTerminal_RecipientToDeadStdout_NothingStored(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("age identity: %v", err)
	}
	t.Run("stdout closed", func(t *testing.T) {
		bin, dir, env := noTerminalInstall(t)
		before := rotateToRecipient(t, bin, dir, env)
		if _, err := rotateStdoutClosed(bin, dir, env, "--recipient", id.Recipient().String()); err == nil {
			t.Fatal("rotate reported success with nowhere to write the encrypted key")
		}
		if after := rotateToRecipient(t, bin, dir, env); after != before+1 {
			t.Fatalf("an undelivered key was stored: generation %d before, %d on the next rotate", before, after)
		}
	})
	t.Run("stdout a pipe with no reader (SIGPIPE)", func(t *testing.T) {
		bin, dir, env := noTerminalInstall(t)
		before := rotateToRecipient(t, bin, dir, env)
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
		cmd := exec.Command(bin, "admin", "recovery-key", "rotate", "--config", "./keyorix.yaml", "--recipient", id.Recipient().String()) // #nosec G204 -- the binary this test built
		cmd.Dir, cmd.Env, cmd.Stdout = dir, env, w
		err = cmd.Run()
		_ = w.Close()
		if err == nil {
			t.Fatal("rotate reported success writing the encrypted key into a pipe nobody reads")
		}
		if after := rotateToRecipient(t, bin, dir, env); after != before+1 {
			t.Fatalf("an undelivered key was stored: generation %d before, %d on the next rotate", before, after)
		}
	})
}

// --recovery-key-file is the unattended plaintext form: the key goes to the
// sheet and nowhere else, stdout names the key id and the path.
func TestAdminRecoveryKey_NoTerminal_RecoveryKeyFile(t *testing.T) {
	check := func(t *testing.T, bin, dir string, env []string) {
		sheet := filepath.Join(t.TempDir(), "sheet.txt")
		stdout, stderr, err := rotateSplit(bin, dir, env, "--recovery-key-file", sheet)
		if err != nil {
			t.Fatalf("rotate --recovery-key-file failed: %v\n%s", err, stderr)
		}
		requireNoKey(t, "stdout", stdout)
		requireNoKey(t, "stderr", stderr)
		resolved, err := filepath.EvalSymlinks(sheet)
		if err != nil {
			t.Fatalf("the sheet is missing: %v", err)
		}
		if !regexp.MustCompile(`Recovery key stored \(key id RK-[0-9A-F]{8}, generation 1\)\. Recovery sheet: ` + regexp.QuoteMeta(resolved) + `\n`).MatchString(stdout) {
			t.Errorf("stdout does not carry the key id, generation and path:\n%s", stdout)
		}
		info, err := os.Stat(sheet)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("sheet mode %v, want 0600", info.Mode().Perm())
		}
		body, err := os.ReadFile(sheet) // #nosec G304 -- test file
		if err != nil {
			t.Fatal(err)
		}
		if !sheetKeyLines.Match(body) || !strings.Contains(string(body), "(generation 1)") {
			t.Fatal("the sheet does not hold the key and its generation")
		}

		// The same path again is refused and the stored key stays generation 1.
		_, stderr, err = rotateSplit(bin, dir, env, "--recovery-key-file", sheet)
		if err == nil || !strings.Contains(stderr, "already exists") {
			t.Fatalf("a second rotate onto the same sheet was not refused: %v\n%s", err, stderr)
		}
		if next := rotateToRecipient(t, bin, dir, env); next != 2 {
			t.Fatalf("the refused rotate moved the generation: the next rotate is generation %d, want 2", next)
		}
	}

	t.Run("SQLite", func(t *testing.T) {
		bin, dir, env := noTerminalInstall(t)
		check(t, bin, dir, env)
	})
	t.Run("Postgres", func(t *testing.T) {
		dsn := adminPgIsolatedDatabaseDSN(t, adminPgTestDSN(t))
		bin := buildServerBinary(t)
		dir := t.TempDir()
		env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-1234")
		writeNoTerminalPostgresConfig(t, dir, dsn)
		adminEncryptionInit(t, bin, dir, env)
		if out, err := runAdmin(t, bin, dir, env, "migrate", "--config", "./keyorix.yaml"); err != nil {
			t.Fatalf("admin migrate failed: %v\n%s", err, out)
		}
		// Without a terminal and without a destination: refused, no row written.
		stdout, stderr, err := rotateSplit(bin, dir, env)
		requireNoKey(t, "stdout", stdout)
		requireNoKey(t, "stderr", stderr)
		if err == nil || !strings.Contains(stderr, "no terminal") {
			t.Fatalf("rotate into a pipe was not refused: %v\n%s", err, stderr)
		}
		check(t, bin, dir, env) // asserts generation 1, so the refusal stored nothing
	})
}

func writeNoTerminalPostgresConfig(t *testing.T, dir, dsn string) {
	t.Helper()
	cfg := "storage:\n  type: postgres\n  database:\n    dsn: " + strconv.Quote(dsn) + "\n" +
		"  encryption:\n    enabled: true\n    dek_path: keys/dek.key\n    salt_path: keys/kek.salt\n" +
		"server:\n  http:\n    enabled: true\n    port: \"8083\"\n  grpc:\n    enabled: false\n"
	if err := os.WriteFile(filepath.Join(dir, "keyorix.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o750); err != nil {
		t.Fatalf("create keys dir: %v", err)
	}
}

// With --recovery-key-file the key is delivered through the file, so a closed
// stdout does not lose it: the sheet exists exactly when the key was stored.
func TestAdminRecoveryKey_NoTerminal_RecoveryKeyFileWithStdoutClosed_Delivered(t *testing.T) {
	bin, dir, env := noTerminalInstall(t)
	sheet := filepath.Join(t.TempDir(), "sheet.txt")
	stderr, err := rotateStdoutClosed(bin, dir, env, "--recovery-key-file", sheet)
	requireNoKey(t, "stderr", stderr)
	if err != nil {
		t.Fatalf("rotate --recovery-key-file with stdout closed failed: %v\n%s", err, stderr)
	}
	body, err := os.ReadFile(sheet) // #nosec G304 -- test file
	if err != nil || !sheetKeyLines.Match(body) {
		t.Fatalf("the key was stored but the sheet does not hold it: %v", err)
	}
	if next := rotateToRecipient(t, bin, dir, env); next != 2 {
		t.Fatalf("the next rotate is generation %d, want 2", next)
	}
}

// The two destinations exclude each other, and nothing is stored or written.
func TestAdminRecoveryKey_NoTerminal_FileAndRecipient_Refused(t *testing.T) {
	bin, dir, env := noTerminalInstall(t)
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("age identity: %v", err)
	}
	sheet := filepath.Join(t.TempDir(), "sheet.txt")
	for _, extra := range [][]string{
		{"--recipient", id.Recipient().String()},
		{"--recipient", id.Recipient().String(), "--output", filepath.Join(t.TempDir(), "key.age")},
		{"--output", filepath.Join(t.TempDir(), "key.age")},
	} {
		_, stderr, err := rotateSplit(bin, dir, env, append([]string{"--recovery-key-file", sheet}, extra...)...)
		if err == nil || !strings.Contains(stderr, "Use one of them.") {
			t.Fatalf("%v with --recovery-key-file was not refused: %v\n%s", extra, err, stderr)
		}
		if _, serr := os.Lstat(sheet); !os.IsNotExist(serr) {
			t.Fatalf("%v: the refused run left a sheet", extra)
		}
		if len(extra) > 2 || extra[0] == "--output" {
			if _, serr := os.Lstat(extra[len(extra)-1]); !os.IsNotExist(serr) {
				t.Fatalf("%v: the refused run left an --output file", extra)
			}
		}
	}
	if next := rotateToRecipient(t, bin, dir, env); next != 1 {
		t.Fatalf("a refused run stored a key: the next rotate is generation %d, want 1", next)
	}
}
