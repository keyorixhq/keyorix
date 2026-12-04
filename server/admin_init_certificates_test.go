package main

// admin_init_certificates_test.go: ADR-126 PR-7 through the real binary. `admin
// init` chooses the certificate source and names, writes server.certificates and
// seeds the passkey identity and the CORS origins; every refusal leaves nothing
// behind; the configs it writes boot.

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readFileT(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test-generated path
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAdminInitCertificates_NoFlagsNoTTYIsPrivateCALocalhost(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	initOut := initToMigrated(t, bin, dir, env)

	cfg := readFileT(t, filepath.Join(dir, "keyorix.yaml"))
	for _, want := range []string{"source: private-ca", `- "localhost"`, "root_key: export"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("default config lacks %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "root_key: discard") || strings.Contains(cfg, `host: "0.0.0.0"`) {
		t.Errorf("default config must keep root_key export and the loopback bind:\n%s", cfg)
	}
	// One plain line each: what was chosen, how to add names, what the root key needs.
	for _, want := range []string{"Certificates: private-ca for localhost", "To add the name or address clients will use", "KEYORIX_CA_ROOT_KEY_PASSPHRASE", "root_key: discard"} {
		if !strings.Contains(initOut, want) {
			t.Errorf("init output lacks %q:\n%s", want, initOut)
		}
	}
	// No legacy self-signed leaf for a config whose certificate the server issues.
	for _, rel := range []string{"certs/server.crt", "certs/server.key"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
			t.Errorf("init generated %s although the server issues its own certificate", rel)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets/metrics_token")); err != nil {
		t.Errorf("the metrics token is still generated: %v", err)
	}
	out, err := runAdmin(t, bin, dir, env, "validate", "--posture", "--config", "./keyorix.yaml")
	if err != nil || !strings.Contains(out, "No deviations found.") {
		t.Fatalf("posture on the default config (err=%v):\n%s", err, out)
	}

	// Fail closed: with the default root_key export and no passphrase source the
	// server refuses to start and says what to set (ADR-126 2.2).
	pinFreeHTTPPort(t, dir)
	srvOut, code := runServerToExit(t, bin, dir, append(env, "KEYORIX_CONFIG_PATH=./keyorix.yaml"))
	if code != 78 || !strings.Contains(srvOut, "KEYORIX_CA_ROOT_KEY_PASSPHRASE") || !strings.Contains(srvOut, "root_key: discard") {
		t.Fatalf("start with the default config and no passphrase: exit %d, want 78 naming what to set:\n%s", code, pcaTail(srvOut))
	}
}

func TestAdminInitCertificates_LANNameServesItsNameOnly(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	initOut := initToMigrated(t, bin, dir, env, "--certificates", "private-ca", "--name", "keyorix.lab.example", "--root-key", "discard")
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	cfg := readFileT(t, cfgPath)
	for _, want := range []string{
		"source: private-ca", `- "keyorix.lab.example"`, "root_key: discard", `host: "0.0.0.0"`,
		`- "https://keyorix.lab.example:8080"`, `rp_id: "keyorix.lab.example"`, "enabled: false",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("LAN config lacks %q:\n%s", want, cfg)
		}
	}
	if !strings.Contains(initOut, "Seeded server.http.allowed_origins and webauthn.rp_id (keyorix.lab.example)") {
		t.Errorf("init did not say what it seeded:\n%s", initOut)
	}
	// The test needs the public CA to verify with: the documented export_ca_file.
	cfg = strings.Replace(cfg, "root_key: discard", "root_key: discard\n      export_ca_file: \"ca.pem\"", 1)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	port := pinFreeHTTPPort(t, dir)

	logPath := filepath.Join(dir, "server.log")
	stop := startLogged(t, bin, dir, append(env, "KEYORIX_CONFIG_PATH=./keyorix.yaml"), logPath)
	defer stop()
	client := awaitHTTPS(t, dir, "keyorix.lab.example", "https://127.0.0.1:"+port, logPath)
	if resp, err := client.Get("https://127.0.0.1:" + port + "/health"); err != nil { //nolint:noctx // test
		t.Fatalf("the configured name does not verify: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	other := clientFor(t, dir, "other.example")
	if _, err := other.Get("https://127.0.0.1:" + port + "/health"); err == nil { //nolint:noctx // test
		t.Fatal("the leaf verified for a name init was not given")
	}
}

func TestAdminInitCertificates_RefusalsWriteNothing(t *testing.T) {
	bin := buildServerBinary(t)
	env := baseEnv(t.TempDir())
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"acme", []string{"--certificates", "acme", "--name", "keyorix.example.com"}, "acme is not available"},
		{"name without a mode", []string{"--name", "keyorix.lab.example"}, "--name needs --certificates"},
		{"wildcard", []string{"--certificates", "private-ca", "--name", "*.lab.example"}, "wildcard"},
		{"proxy without proxies", []string{"--certificates", "proxy"}, "trusted_proxies"},
		{"byo without files", []string{"--certificates", "byo", "--name", "keyorix.lab.example"}, "--byo-cert-file"},
		{"dev with a mode", []string{"--dev", "--certificates", "private-ca"}, "--dev"},
		{"legacy dns name flag", []string{"--tls-dns-name", "backend"}, "--tls-dns-name"},
		{"discard with an export path", []string{"--certificates", "private-ca", "--root-key", "discard", "--root-key-export-path", "/media/usb/r.key"}, "discard"},
		{"root key passphrase as a flag does not exist", []string{"--certificates", "private-ca", "--root-key-passphrase", "hunter2"}, "unknown flag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			out, err := runAdmin(t, bin, dir, env, append([]string{"init", "--config", "./keyorix.yaml"}, tc.args...)...)
			if err == nil {
				t.Fatalf("init %v must be refused:\n%s", tc.args, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("refusal does not mention %q:\n%s", tc.want, out)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 0 {
				t.Errorf("a refused init left files behind: %v", entries)
			}
		})
	}
}

func TestAdminInitCertificates_ExistingConfigIsNeverChangedByTheFlags(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := baseEnv(dir)
	if out, err := runAdmin(t, bin, dir, env, "init", "--dev", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("init --dev: %v\n%s", err, out)
	}
	before := readFileT(t, filepath.Join(dir, "keyorix.yaml"))
	out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml", "--certificates", "private-ca", "--name", "keyorix.lab.example")
	if err == nil || !strings.Contains(out, "never changes an existing config") {
		t.Fatalf("flags with an existing config must be refused, got err=%v:\n%s", err, out)
	}
	if readFileT(t, filepath.Join(dir, "keyorix.yaml")) != before {
		t.Fatal("init changed an existing config")
	}
}

func TestAdminInitCertificates_SecureFilesSkipsTheLeafForADeclaredSource(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := baseEnv(dir)
	if out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if err := os.Remove(filepath.Join(dir, "secrets/metrics_token")); err != nil {
		t.Fatal(err)
	}
	// An orchestrator re-runs --secure-files on the config init wrote.
	out, err := runAdmin(t, bin, dir, env, "init", "--secure-files", "--config", "./keyorix.yaml")
	if err != nil {
		t.Fatalf("init --secure-files: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "certs")); err == nil {
		t.Errorf("--secure-files generated a certificate for a config whose source is private-ca:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets/metrics_token")); err != nil {
		t.Errorf("--secure-files no longer generates the metrics token: %v", err)
	}
	if !strings.Contains(out, "server.certificates.source is private-ca, so init generates no certificate file") {
		t.Errorf("the skip is not said:\n%s", out)
	}
	out, err = runAdmin(t, bin, dir, env, "init", "--secure-files", "--certificates", "private-ca", "--config", "./keyorix.yaml")
	if err == nil || !strings.Contains(out, "never writes one") {
		t.Fatalf("--secure-files with --certificates must be refused, got err=%v:\n%s", err, out)
	}
}

func TestAdminInitCertificates_ProxyConfigBootsAndAnswersLoopback(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	initToMigrated(t, bin, dir, env, "--certificates", "proxy", "--trusted-proxy", "10.0.0.5")
	cfg := readFileT(t, filepath.Join(dir, "keyorix.yaml"))
	for _, want := range []string{"source: proxy", `- "10.0.0.5"`, `host: "0.0.0.0"`, "require_transport_tls: false"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("proxy config lacks %q:\n%s", want, cfg)
		}
	}
	out, err := runAdmin(t, bin, dir, env, "validate", "--posture", "--config", "./keyorix.yaml")
	// Today proxy mode still needs require_transport_tls: false to start, which posture
	// counts as one deviation (ask tls7-proxy-mode-posture-deviation); nothing else may
	// be reported, and the proxy line must be there.
	if err == nil || !strings.Contains(out, "1 deviation(s) found") || !strings.Contains(out, "security.insecure_allow_cleartext_transport") ||
		!strings.Contains(out, "TLS terminated at proxy") {
		t.Fatalf("posture on the proxy config: want exactly the known cleartext-setting deviation (err=%v):\n%s", err, out)
	}

	// The proxy's own address is the only peer besides loopback; a health check
	// from this machine (loopback) is answered in cleartext.
	port := pinFreeHTTPPort(t, dir)
	startServerInDir(t, bin, dir, env)
	waitForHealth(t, &http.Client{Timeout: 5 * time.Second}, "http://127.0.0.1:"+port+"/health", dir)
}
