package main

// encryption_at_rest_refusal_integration_test.go -- REDTEAM D-6 (DATA F17): the real
// server binary refuses storage.encryption.enabled: false unless
// storage.encryption.insecure_disable_encryption_at_rest is set, and with the
// opt-out it starts and reports the deviation. One start per state, each on a
// fresh `admin init --dev` install (SQLite).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const encryptionOnBlock = "  encryption:\n    # Enable envelope encryption\n    enabled: true\n"

// initEncryptionStateInstall runs `admin init --dev` in a fresh directory and
// rewrites its storage.encryption block for the state under test.
func initEncryptionStateInstall(t *testing.T, bin string, encryptionBlock string) (dir string, env []string) {
	t.Helper()
	dir = t.TempDir()
	env = append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-enc-off-refuse")
	if out, err := runAdmin(t, bin, dir, env, "init", "--dev", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin init failed: %v\n%s", err, out)
	}
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // test-generated path under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), encryptionOnBlock) {
		t.Fatalf("admin init --dev no longer writes the encryption block this test rewrites:\n%s", raw)
	}
	if err := os.WriteFile(cfgPath, []byte(strings.Replace(string(raw), encryptionOnBlock, encryptionBlock, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, env
}

func serverCmd(t *testing.T, bin, dir string, env []string) (*exec.Cmd, string) {
	t.Helper()
	cmd := exec.Command(bin) //nolint:gosec // bin is this suite's own freshly built binary
	cmd.Dir = dir
	cmd.Env = append(append([]string{}, env...), "KEYORIX_CONFIG_PATH=./keyorix.yaml")
	logPath := filepath.Join(dir, "server.log")
	logFile, err := os.Create(logPath) //nolint:gosec // test-generated path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	cmd.Stdout, cmd.Stderr = logFile, logFile
	return cmd, logPath
}

func TestEncryptionAtRest_StartupStates(t *testing.T) {
	bin := buildServerBinary(t)

	t.Run("encryption on: starts", func(t *testing.T) {
		dir, env := initEncryptionStateInstall(t, bin, encryptionOnBlock)
		adminEncryptionInit(t, bin, dir, env)
		port := pinFreeHTTPPort(t, dir)
		cmd, logPath := serverCmd(t, bin, dir, env)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start server: %v", err)
		}
		awaitServerHealthy(t, cmd, logPath, "http://127.0.0.1:"+port)
		logText := readFileString(t, logPath)
		if strings.Contains(logText, "storage.encryption.insecure_disable_encryption_at_rest is in effect") {
			t.Fatalf("an encrypted install reported the encryption-off deviation:\n%s", logText)
		}
	})

	t.Run("encryption off without the opt-out: refused", func(t *testing.T) {
		dir, env := initEncryptionStateInstall(t, bin, "  encryption:\n    enabled: false\n")
		pinFreeHTTPPort(t, dir)
		cmd, logPath := serverCmd(t, bin, dir, env)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start server: %v", err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		var werr error
		select {
		case werr = <-exited:
		case <-time.After(60 * time.Second):
			_ = cmd.Process.Kill()
			t.Logf("server wait after kill: %v", <-exited)
			t.Fatalf("the server did not refuse encryption off without the opt-out; log:\n%s", readFileString(t, logPath))
		}
		logText := readFileString(t, logPath)
		var exitErr *exec.ExitError
		if !errors.As(werr, &exitErr) || exitErr.ExitCode() != exitOperatorFix {
			t.Fatalf("want exit %d (operator fix), got %v; log:\n%s", exitOperatorFix, werr, logText)
		}
		for _, want := range []string{
			"encryption at rest: storage.encryption.enabled is false",
			"storage.encryption.insecure_disable_encryption_at_rest: true",
			"secret values, dynamic-secret admin DSNs, dynamic-secret lease credentials and notification channel URLs in clear",
		} {
			if !strings.Contains(logText, want) {
				t.Errorf("refusal does not say %q; log:\n%s", want, logText)
			}
		}
		if strings.Contains(logText, "HTTP server listening") {
			t.Errorf("a listener came up before the refusal; log:\n%s", logText)
		}
		// The key is unset, so the weakening is not in effect (the server never runs
		// that way), and a pass that is about to refuse must not announce success.
		for _, unwanted := range []string{"storage.encryption.insecure_disable_encryption_at_rest is in effect", "Startup validation passed"} {
			if strings.Contains(logText, unwanted) {
				t.Errorf("the refused boot printed %q, contradicting its own refusal; log:\n%s", unwanted, logText)
			}
		}
	})

	t.Run("encryption off with the opt-out false: refused, no in-effect line", func(t *testing.T) {
		dir, env := initEncryptionStateInstall(t, bin, "  encryption:\n    enabled: false\n    insecure_disable_encryption_at_rest: false\n")
		pinFreeHTTPPort(t, dir)
		cmd, logPath := serverCmd(t, bin, dir, env)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start server: %v", err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		var werr error
		select {
		case werr = <-exited:
		case <-time.After(60 * time.Second):
			_ = cmd.Process.Kill()
			t.Logf("server wait after kill: %v", <-exited)
			t.Fatalf("the server did not refuse encryption off with the opt-out false; log:\n%s", readFileString(t, logPath))
		}
		logText := readFileString(t, logPath)
		var exitErr *exec.ExitError
		if !errors.As(werr, &exitErr) || exitErr.ExitCode() != exitOperatorFix {
			t.Fatalf("want exit %d (operator fix), got %v; log:\n%s", exitOperatorFix, werr, logText)
		}
		for _, unwanted := range []string{"storage.encryption.insecure_disable_encryption_at_rest is in effect", "Startup validation passed"} {
			if strings.Contains(logText, unwanted) {
				t.Errorf("the refused boot printed %q; log:\n%s", unwanted, logText)
			}
		}
	})

	t.Run("encryption off with the opt-out: starts and reports it", func(t *testing.T) {
		dir, env := initEncryptionStateInstall(t, bin, "  encryption:\n    enabled: false\n    insecure_disable_encryption_at_rest: true\n")
		port := pinFreeHTTPPort(t, dir)
		cmd, logPath := serverCmd(t, bin, dir, env)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start server: %v", err)
		}
		awaitServerHealthy(t, cmd, logPath, "http://127.0.0.1:"+port)
		logText := readFileString(t, logPath)
		if !strings.Contains(logText, "WARNING: storage.encryption.insecure_disable_encryption_at_rest is in effect") {
			t.Fatalf("the started server did not report the encryption-off deviation; log:\n%s", logText)
		}
	})
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // test-generated path
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
