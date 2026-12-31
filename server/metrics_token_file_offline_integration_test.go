package main

// metrics_token_file_offline_integration_test.go -- PILOT-STARTUP-OPS-1 item 3: with
// server.http.metrics_token_file naming a file that does not exist (a replacement
// host that has config and certs but not yet the secrets files), the real server
// still refuses to start, while the offline admin commands, which never serve
// /metrics, run.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMetricsTokenFileMissing_ServerRefusesOfflineAdminRuns(t *testing.T) {
	bin := buildServerBinary(t)
	dir, env := initEncryptionStateInstall(t, bin, "  encryption:\n    enabled: false\n    insecure_disable_encryption_at_rest: true\n")
	pinFreeHTTPPort(t, dir)

	missing := filepath.Join(dir, "secrets", "metrics_token")
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // test-generated path under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	const httpBlock = "\n  http:\n"
	if !strings.Contains(string(raw), httpBlock) {
		t.Fatalf("admin init --dev no longer writes a server.http block this test extends:\n%s", raw)
	}
	patched := strings.Replace(string(raw), httpBlock, httpBlock+"    metrics_token_file: "+missing+"\n", 1)
	if err := os.WriteFile(cfgPath, []byte(patched), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("server start refuses", func(t *testing.T) {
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
			t.Fatalf("the server did not refuse a missing metrics_token_file; log:\n%s", readFileString(t, logPath))
		}
		logText := readFileString(t, logPath)
		var exitErr *exec.ExitError
		if !errors.As(werr, &exitErr) || exitErr.ExitCode() != exitOperatorFix {
			t.Fatalf("want exit %d (operator fix), got %v; log:\n%s", exitOperatorFix, werr, logText)
		}
		if !strings.Contains(logText, "metrics_token_file") {
			t.Errorf("the refusal does not name metrics_token_file; log:\n%s", logText)
		}
	})

	for _, args := range [][]string{
		{"verify-audit"},
		{"migrate"},
		{"audit"},
	} {
		t.Run("admin "+args[0]+" ignores it", func(t *testing.T) {
			out, _ := runAdmin(t, bin, dir, append(append([]string{}, env...), "KEYORIX_CONFIG_PATH=./keyorix.yaml"), args...)
			if strings.Contains(out, "metrics_token_file") || strings.Contains(out, "secret file security") {
				t.Errorf("admin %s refused on the missing metrics token file:\n%s", args[0], out)
			}
		})
	}
}
