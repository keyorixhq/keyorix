package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestPrivateCA_RealServer drives ADR-126 private-ca through the real binary on
// SQLite, the way an operator does: a first start without a passphrase is
// refused (exit 78) and creates nothing; with one it creates the CA, writes the
// encrypted root-key export and the public CA file, prints the banner and
// serves HTTPS that verifies against the CA for its names and not for another;
// `admin tls status` prints the same fingerprint offline; a restart without the
// passphrase reuses the same CA.
func TestPrivateCA_RealServer(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	usb := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-tls-bootstrap-4")
	export := filepath.Join(usb, "keyorix-root.key")
	initToMigrated(t, bin, dir, env, "--certificates", "private-ca", "--name", "localhost", "--root-key-export-path", export)
	port := pinFreeHTTPPort(t, dir)

	cfgPath := filepath.Join(dir, "keyorix.yaml")
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // test-generated path
	if err != nil {
		t.Fatal(err)
	}
	anchor := []byte("      root_key_export_path: \"" + export + "\"\n")
	if !bytes.Contains(raw, anchor) {
		t.Fatal("init config does not carry the export path")
	}
	if err := os.WriteFile(cfgPath, bytes.Replace(raw, anchor, append(anchor, []byte("      export_ca_file: \"ca.pem\"\n")...), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	env = append(env, "KEYORIX_CONFIG_PATH=./keyorix.yaml")

	// 1. No passphrase source: refused, nothing created.
	out, code := runServerToExit(t, bin, dir, env)
	if code != 78 || !strings.Contains(out, "KEYORIX_CA_ROOT_KEY_PASSPHRASE") || !strings.Contains(out, "root_key: discard") {
		t.Fatalf("start without a passphrase: exit %d, want 78 with what to set:\n%s", code, pcaTail(out))
	}
	if _, err := os.Stat(export); err == nil {
		t.Fatal("a refused start wrote the root-key export")
	}
	if st, err := runAdmin(t, bin, dir, env, "tls", "status", "--config", "./keyorix.yaml"); err == nil || !strings.Contains(st, "no private CA") {
		t.Fatalf("after a refused start: admin tls status = %v\n%s", err, st)
	}

	// 2. With a passphrase file: the CA is created and served.
	pass := filepath.Join(dir, "ca-pass")
	if err := os.WriteFile(pass, []byte("correct horse battery staple 42\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "first.log")
	stop := startLogged(t, bin, dir, append(env, "KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE="+pass), logPath)
	client := awaitHTTPS(t, dir, "localhost", "https://localhost:"+port, logPath)
	logRaw, _ := os.ReadFile(logPath) //nolint:gosec // test-generated path
	fp := regexp.MustCompile(`CA fingerprint  (SHA256:[0-9A-F:]+)`).FindStringSubmatch(string(logRaw))
	if fp == nil || !strings.Contains(string(logRaw), "Keyorix private CA created (names: localhost)") {
		t.Fatalf("no creation banner with a fingerprint:\n%s", pcaTail(string(logRaw)))
	}
	if fi, err := os.Stat(export); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("root-key export: %v %v", fi, err)
	}
	if resp, err := client.Get("https://127.0.0.1:" + port + "/health"); err != nil { //nolint:noctx // test
		t.Fatalf("127.0.0.1 is a loopback name of the leaf: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	other := clientFor(t, dir, "other.example")
	if _, err := other.Get("https://localhost:" + port + "/health"); err == nil { //nolint:noctx // test
		t.Fatal("the leaf verified for a name that is not configured")
	}

	st, err := runAdmin(t, bin, dir, env, "tls", "status", "--config", "./keyorix.yaml")
	if err != nil || !strings.Contains(st, "CA fingerprint  "+fp[1]) || !strings.Contains(st, export) {
		t.Fatalf("admin tls status (server running): %v\n%s", err, st)
	}
	pemCmd := exec.Command(bin, "admin", "tls", "status", "--ca-pem", "--config", "./keyorix.yaml") //nolint:gosec // own binary
	pemCmd.Dir, pemCmd.Env = dir, env
	pemOut, err := pemCmd.Output()
	if err != nil {
		t.Fatalf("admin tls status --ca-pem: %v", err)
	}
	caFile, _ := os.ReadFile(filepath.Join(dir, "ca.pem")) //nolint:gosec // test-generated path
	if len(caFile) == 0 || !bytes.Equal(pemOut, caFile) {
		t.Fatalf("admin tls status --ca-pem differs from export_ca_file:\n%s", pemOut)
	}
	stop()

	// 3. Restart without a passphrase: same CA.
	logPath = filepath.Join(dir, "second.log")
	stop = startLogged(t, bin, dir, env, logPath)
	defer stop()
	awaitHTTPS(t, dir, "localhost", "https://localhost:"+port, logPath)
	logRaw, _ = os.ReadFile(logPath) //nolint:gosec // test-generated path
	if !strings.Contains(string(logRaw), "CA fingerprint  "+fp[1]) || strings.Contains(string(logRaw), "private CA created") {
		t.Fatalf("restart did not reuse the CA:\n%s", pcaTail(string(logRaw)))
	}
}

func runServerToExit(t *testing.T, bin, dir string, env []string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin) //nolint:gosec // own binary
	cmd.Dir, cmd.Env = dir, env
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return buf.String(), ee.ExitCode()
		}
		return buf.String(), 0
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("server did not exit:\n%s", pcaTail(buf.String()))
	}
	return "", -1
}

func startLogged(t *testing.T, bin, dir string, env []string, logPath string) func() {
	t.Helper()
	f, err := os.Create(logPath) //nolint:gosec // test-generated path
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin) //nolint:gosec // own binary
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, f, f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		_ = f.Close()
	}
	t.Cleanup(stop)
	return stop
}

// clientFor trusts only dir/ca.pem and checks the server name serverName.
func clientFor(t *testing.T, dir, serverName string) *http.Client {
	t.Helper()
	c, err := tryClientFor(dir, serverName)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// tryClientFor is clientFor without the Fatal: the server rewrites ca.pem on
// every start (O_TRUNC, then write), so a poll can see it empty or partial.
func tryClientFor(dir, serverName string) (*http.Client, error) {
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem")) //nolint:gosec // test-generated path
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("ca.pem holds no certificate")
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}}}, nil
}

func awaitHTTPS(t *testing.T, dir, serverName, base, logPath string) *http.Client {
	t.Helper()
	var lastErr error
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "ca.pem")); err != nil {
			lastErr = err
			continue
		}
		c, err := tryClientFor(dir, serverName)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := c.Get(base + "/health") //nolint:noctx // test-local liveness poll
		if err == nil {
			_ = resp.Body.Close()
			return c
		}
		lastErr = err
	}
	raw, _ := os.ReadFile(logPath) //nolint:gosec // test-generated path
	t.Fatalf("HTTPS never verified against the private CA at %s: %v\n%s", base, lastErr, pcaTail(string(raw)))
	return nil
}

func pcaTail(s string) string {
	if len(s) > 6000 {
		return s[len(s)-6000:]
	}
	return s
}
