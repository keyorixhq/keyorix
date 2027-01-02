package main

// admin_init_certificates_test.go: ADR-126 PR-7 through the real binary. `admin
// init` chooses the certificate source and names, writes server.certificates and
// seeds the passkey identity and the CORS origins; every refusal leaves nothing
// behind; the configs it writes boot.

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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

// The no-flag, no-terminal init of the real binary chooses private-ca for
// localhost (ADR-126 2.2, decision 4): no self-signed pair, root_key export, the
// loopback bind, and a note on how to add names or ask for the old certificate.
func TestAdminInitCertificates_NoFlagsNoTTYIsPrivateCAForLocalhost(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := baseEnv(dir)

	initOut, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml")
	if err != nil {
		t.Fatalf("admin init: %v\n%s", err, initOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets/metrics_token")); err != nil {
		t.Errorf("the default init did not generate secrets/metrics_token: %v", err)
	}
	for _, rel := range []string{"certs/server.crt", "certs/server.key"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); !os.IsNotExist(err) {
			t.Errorf("the default init generated the self-signed %s (stat err %v)", rel, err)
		}
	}
	cfg := readFileT(t, filepath.Join(dir, "keyorix.yaml"))
	for _, want := range []string{"source: private-ca", `- "localhost"`, "root_key: export"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("the default config lacks %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, `host: "0.0.0.0"`) || strings.Contains(cfg, "root_key: discard") {
		t.Errorf("the default must keep the loopback bind and root_key export:\n%s", cfg)
	}
	for _, want := range []string{"Certificates: private-ca for localhost", "KEYORIX_CA_ROOT_KEY_PASSPHRASE", "--name <dns-or-ip>", "--certificates self-signed"} {
		if !strings.Contains(initOut, want) {
			t.Errorf("init output lacks %q:\n%s", want, initOut)
		}
	}
}

// --certificates self-signed keeps the legacy secure baseline of earlier
// releases: the self-signed pair, no server.certificates block, nothing that
// needs a root-key export.
func TestAdminInitCertificates_SelfSignedKeepsTheLegacyBaseline(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := baseEnv(dir)

	initOut, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml", "--certificates", "self-signed")
	if err != nil {
		t.Fatalf("admin init --certificates self-signed: %v\n%s", err, initOut)
	}
	for _, rel := range []string{"certs/server.crt", "certs/server.key", "secrets/metrics_token"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Errorf("--certificates self-signed did not generate %s: %v", rel, err)
		}
	}
	cfg := readFileT(t, filepath.Join(dir, "keyorix.yaml"))
	for _, stale := range []string{"certificates:", "source: private-ca", "root_key", "private_ca", "webauthn:"} {
		if strings.Contains(cfg, stale) {
			t.Errorf("the self-signed config carries %q:\n%s", stale, cfg)
		}
	}
	if !strings.Contains(cfg, `cert_file: "certs/server.crt"`) {
		t.Errorf("the self-signed config does not serve the generated certificate:\n%s", cfg)
	}
	if !strings.Contains(initOut, "Certificates: self-signed certs/server.crt") {
		t.Errorf("init output does not name the self-signed certificate:\n%s", initOut)
	}
	if strings.Contains(initOut, "KEYORIX_CA_ROOT_KEY_PASSPHRASE") || strings.Contains(initOut, "Certificates: private-ca") {
		t.Errorf("the self-signed init talks as if it chose private-ca:\n%s", initOut)
	}
}

// --tls-dns-name names the legacy self-signed certificate, so alone it still
// asks for it; it is refused only together with a --certificates other than
// self-signed.
func TestAdminInitCertificates_TLSDNSNameStillWorksForANewConfig(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := baseEnv(dir)
	if out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml", "--tls-dns-name", "backend"); err != nil {
		t.Fatalf("init --tls-dns-name for a new config: %v\n%s", err, out)
	}
	block, _ := pem.Decode([]byte(readFileT(t, filepath.Join(dir, "certs/server.crt"))))
	if block == nil {
		t.Fatal("certs/server.crt is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cert.DNSNames, "backend") {
		t.Fatalf("the generated certificate does not carry --tls-dns-name: %v", cert.DNSNames)
	}
	if strings.Contains(readFileT(t, filepath.Join(dir, "keyorix.yaml")), "certificates:") {
		t.Fatal("--tls-dns-name wrote a server.certificates block")
	}
}

// --certificates private-ca without --root-key is root_key export: the server
// refuses to start until it has a passphrase source and says what to set.
func TestAdminInitCertificates_PrivateCALocalhostExportFailsClosedWithoutPassphrase(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	initOut := initToMigrated(t, bin, dir, env, "--certificates", "private-ca")

	cfg := readFileT(t, filepath.Join(dir, "keyorix.yaml"))
	for _, want := range []string{"source: private-ca", `- "localhost"`, "root_key: export"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("private-ca config lacks %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "root_key: discard") || strings.Contains(cfg, `host: "0.0.0.0"`) {
		t.Errorf("private-ca for localhost must keep root_key export and the loopback bind:\n%s", cfg)
	}
	for _, want := range []string{"Certificates: private-ca for localhost", "KEYORIX_CA_ROOT_KEY_PASSPHRASE", "root_key: discard"} {
		if !strings.Contains(initOut, want) {
			t.Errorf("init output lacks %q:\n%s", want, initOut)
		}
	}
	for _, rel := range []string{"certs/server.crt", "certs/server.key"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
			t.Errorf("init generated %s although the server issues its own certificate", rel)
		}
	}
	out, err := runAdmin(t, bin, dir, env, "validate", "--posture", "--config", "./keyorix.yaml")
	if err != nil || !strings.Contains(out, "No deviations found.") {
		t.Fatalf("posture on the private-ca config (err=%v):\n%s", err, out)
	}

	pinFreeHTTPPort(t, dir)
	srvOut, code := runServerToExit(t, bin, dir, append(env, "KEYORIX_CONFIG_PATH=./keyorix.yaml"))
	if code != 78 || !strings.Contains(srvOut, "KEYORIX_CA_ROOT_KEY_PASSPHRASE") || !strings.Contains(srvOut, "root_key: discard") {
		t.Fatalf("start with root_key export and no passphrase: exit %d, want 78 naming what to set:\n%s", code, pcaTail(srvOut))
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
		{"acme without a name", []string{"--certificates", "acme"}, "--certificates acme needs --name"},
		{"name without a mode", []string{"--name", "keyorix.lab.example"}, "--name needs --certificates"},
		{"wildcard", []string{"--certificates", "private-ca", "--name", "*.lab.example"}, "wildcard"},
		{"proxy without proxies", []string{"--certificates", "proxy"}, "trusted_proxies"},
		{"byo without files", []string{"--certificates", "byo", "--name", "keyorix.lab.example"}, "--byo-cert-file"},
		{"dev with a mode", []string{"--dev", "--certificates", "private-ca"}, "--dev"},
		{"legacy dns name flag with a mode", []string{"--tls-dns-name", "backend", "--certificates", "private-ca"}, "--tls-dns-name"},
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
	if out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml", "--certificates", "private-ca", "--root-key", "discard"); err != nil {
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
	pinFreeHTTPPort(t, dir)
	port := startServerInDir(t, bin, dir, env)
	waitForHealth(t, &http.Client{Timeout: 5 * time.Second}, "http://127.0.0.1:"+port+"/health", dir)
}
