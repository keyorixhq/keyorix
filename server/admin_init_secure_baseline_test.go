package main

// admin_init_secure_baseline_test.go: SECURE-DEFAULT-1. ADR-112 §4 requires the
// posture command, run against the default configuration, to report zero
// deviations. The default configuration is what `keyorix-server admin init`
// writes, so this drives the documented first-install sequence against the real
// binary (init -> encryption init -> migrate -> validate --posture) and requires
// a clean report, then boots the server on that config and checks the generated
// TLS certificate and metrics token actually take effect.
//
// The --dev config is the deliberate exception: it must say DEV-ONLY in the file
// and must FAIL the posture check, so it can never be mistaken for the default.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const secureBaselinePassphrase = "test-passphrase-secure-baseline"

// initToMigrated runs the documented first-install sequence in dir.
func initToMigrated(t *testing.T, bin, dir string, env []string, initArgs ...string) string {
	t.Helper()
	initOut, err := runAdmin(t, bin, dir, env, append([]string{"init", "--config", "./keyorix.yaml"}, initArgs...)...)
	if err != nil {
		t.Fatalf("admin init %v failed: %v\n%s", initArgs, err, initOut)
	}
	if out, err := runAdmin(t, bin, dir, env, "encryption", "init", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin encryption init failed: %v\n%s", err, out)
	}
	if out, err := runAdmin(t, bin, dir, env, "migrate", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin migrate failed: %v\n%s", err, out)
	}
	return initOut
}

// The config a fresh `admin init` writes with no flag and no terminal (private-ca
// for localhost, ADR-126 2.2) passes the ADR-112 posture check and boots: the
// root-key export is given as documented, clients trust the CA, and /metrics is
// gated on the generated token. TestAdminInit_SelfSignedConfigPassesSecureBaselinePosture
// covers --certificates self-signed.
func TestAdminInit_DefaultConfigPassesSecureBaselinePosture(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	initOut := initToMigrated(t, bin, dir, env)
	token := requireSecureBaselineFiles(t, dir, initOut, "keyorix.yaml", "secrets/metrics_token")
	for _, rel := range []string{"certs/server.crt", "certs/server.key"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); !os.IsNotExist(err) {
			t.Errorf("the default init generated the self-signed %s (stat err %v)", rel, err)
		}
	}
	if !strings.Contains(initOut, "Certificates: private-ca for localhost") {
		t.Fatalf("the default init did not choose private-ca for localhost:\n%s", initOut)
	}

	out, err := runAdmin(t, bin, dir, env, "validate", "--posture", "--config", "./keyorix.yaml")
	if err != nil || !strings.Contains(out, "No deviations found.") {
		t.Fatalf("validate --posture on the config admin init generated must report zero deviations (err=%v):\n%s", err, out)
	}

	// Boot as the notes say: a passphrase and an export path for the root key
	// (the test also asks for the public CA file to verify with).
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // test-generated path
	if err != nil {
		t.Fatal(err)
	}
	anchor := regexp.MustCompile(`(?m)^      root_key: export.*\n`)
	export := filepath.Join(t.TempDir(), "keyorix-root.key")
	if !anchor.Match(raw) {
		t.Fatalf("the default config has no root_key: export line:\n%s", raw)
	}
	raw = anchor.ReplaceAllFunc(raw, func(m []byte) []byte {
		return append(slices.Clone(m), []byte("      root_key_export_path: \""+export+"\"\n      export_ca_file: \"ca.pem\"\n")...)
	})
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	pass := filepath.Join(dir, "ca-pass")
	if err := os.WriteFile(pass, []byte("correct horse battery staple 112\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port := pinFreeHTTPPort(t, dir)
	logPath := filepath.Join(dir, "server.log")
	stop := startLogged(t, bin, dir, append(env, "KEYORIX_CONFIG_PATH=./keyorix.yaml", "KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE="+pass), logPath)
	defer stop()
	base := "https://localhost:" + port
	client := awaitHTTPS(t, dir, "localhost", base, logPath)
	if fi, err := os.Stat(export); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("root-key export: %v %v", fi, err)
	}
	requireMetricsGatedAndNoCleartext(t, client, base, port, token)
}

// --certificates self-signed writes the legacy secure baseline of earlier
// releases; it passes the same posture check and boots on the generated pair.
func TestAdminInit_SelfSignedConfigPassesSecureBaselinePosture(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	initOut := initToMigrated(t, bin, dir, env, "--certificates", "self-signed")
	token := requireSecureBaselineFiles(t, dir, initOut, "keyorix.yaml", "secrets/metrics_token", "certs/server.key", "certs/server.crt")
	keyPEM, err := os.ReadFile(filepath.Join(dir, "certs/server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(initOut, strings.TrimSpace(string(keyPEM))) || strings.Contains(initOut, "PRIVATE KEY") {
		t.Fatalf("admin init printed the TLS private key to stdout:\n%s", initOut)
	}
	// The printed trust step names the generated certificate.
	if !strings.Contains(initOut, "keyorix config set ca_file ") || !strings.Contains(initOut, "KEYORIX_CA_FILE=") {
		t.Fatalf("admin init did not print how to trust the generated certificate:\n%s", initOut)
	}
	if out, err := runAdmin(t, bin, dir, env, "validate", "--posture", "--config", "./keyorix.yaml"); err != nil || !strings.Contains(out, "No deviations found.") {
		t.Fatalf("validate --posture on the self-signed config must report zero deviations (err=%v):\n%s", err, out)
	}

	setConfigPort(t, filepath.Join(dir, "keyorix.yaml"), freeTCPPort(t))
	port := startServerInDir(t, bin, dir, env)
	pool := x509.NewCertPool()
	certPEM, err := os.ReadFile(filepath.Join(dir, "certs/server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("certs/server.crt is not a PEM certificate")
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}
	base := "https://localhost:" + port
	waitForHealth(t, client, base+"/health", dir)
	requireMetricsGatedAndNoCleartext(t, client, base, port, token)
}

// requireSecureBaselineFiles checks the files init generated: present, 0600, the
// metrics token long enough, never printed and only referenced by the config,
// which is not the DEV-ONLY variant. It returns the token.
func requireSecureBaselineFiles(t *testing.T, dir, initOut string, rels ...string) string {
	t.Helper()
	for _, rel := range rels {
		info, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("admin init did not create %s: %v", rel, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s has mode %04o, want 0600", rel, perm)
		}
	}
	tokenBytes, err := os.ReadFile(filepath.Join(dir, "secrets/metrics_token"))
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if len(token) < 32 {
		t.Fatalf("metrics token is %d characters, want at least 32", len(token))
	}
	if strings.Contains(initOut, token) {
		t.Fatalf("admin init printed the generated metrics token to stdout:\n%s", initOut)
	}
	cfgBytes, err := os.ReadFile(filepath.Join(dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfgBytes), token) {
		t.Fatal("the generated config contains the metrics token itself; it must only reference the token file")
	}
	if strings.Contains(string(cfgBytes), "DEV-ONLY") {
		t.Fatal("the secure config is labelled DEV-ONLY")
	}
	return token
}

// requireMetricsGatedAndNoCleartext: /metrics answers 401 without the token and
// 200 with it, and the port does not serve /health in cleartext.
func requireMetricsGatedAndNoCleartext(t *testing.T, client *http.Client, base, port, token string) {
	t.Helper()
	if code := getStatus(t, client, base+"/metrics", ""); code != http.StatusUnauthorized {
		t.Errorf("/metrics without the token: status %d, want 401", code)
	}
	if code := getStatus(t, client, base+"/metrics", token); code != http.StatusOK {
		t.Errorf("/metrics with the generated token: status %d, want 200", code)
	}
	plain := &http.Client{Timeout: 5 * time.Second}
	if resp, err := plain.Get("http://localhost:" + port + "/health"); err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && strings.Contains(string(body), "ok") {
			t.Errorf("the generated config served /health over cleartext HTTP")
		}
	}
}

func TestAdminInitDev_IsLabelledAndFailsSecureBaselinePosture(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	initToMigrated(t, bin, dir, env, "--dev")

	raw, err := os.ReadFile(filepath.Join(dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "DEV-ONLY") {
		t.Fatalf("admin init --dev wrote a config without the DEV-ONLY label:\n%s", raw)
	}
	for _, rel := range []string{"secrets/metrics_token", "certs/server.key", "certs/server.crt"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
			t.Errorf("admin init --dev generated %s; the dev config does not reference it", rel)
		}
	}

	out, err := runAdmin(t, bin, dir, env, "validate", "--posture", "--config", "./keyorix.yaml")
	if err == nil {
		t.Fatalf("validate --posture must fail on the --dev config, got exit 0:\n%s", out)
	}
	for _, want := range []string{
		"security.insecure_allow_cleartext_transport",
		"server.insecure_allow_unauthenticated_metrics",
		"server.insecure_disable_api_ratelimit",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("validate --posture on the --dev config does not report %s:\n%s", want, out)
		}
	}
}

// TestAdminInit_ExistingConfigIsNotChanged: ADR-112 "no silent change" for
// existing installs. Re-running admin init next to an existing config leaves the
// config alone and generates nothing it would reference.
func TestAdminInit_ExistingConfigIsNotChanged(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD="+secureBaselinePassphrase)

	if out, err := runAdmin(t, bin, dir, env, "init", "--dev", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin init --dev failed: %v\n%s", err, out)
	}
	before, err := os.ReadFile(filepath.Join(dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("second admin init failed: %v\n%s", err, out)
	}
	after, err := os.ReadFile(filepath.Join(dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("admin init rewrote an existing config without --overwrite-existing")
	}
	for _, rel := range []string{"secrets/metrics_token", "certs/server.key"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
			t.Errorf("admin init generated %s for an existing config it did not write", rel)
		}
	}
}

var configPortLine = regexp.MustCompile(`(?m)^(    port: )"8080"`)

// setConfigPort points the HTTP listener of an admin-init config at port.
func setConfigPort(t *testing.T, path, port string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !configPortLine.Match(raw) {
		t.Fatalf("%s has no `port: \"8080\"` line to rewrite", path)
	}
	if err := os.WriteFile(path, configPortLine.ReplaceAll(raw, []byte(fmt.Sprintf(`${1}"%s"`, port))), 0o600); err != nil {
		t.Fatal(err)
	}
}

// pinFreeHTTPPort rewrites the HTTP port of the `admin init` config in dir
// (the product default, 8080) to a free ephemeral port and returns it. Tests
// that boot the real binary from an `admin init` config must call this before
// the first boot so they neither collide with a developer's server on 8080 nor
// with each other; the product default is untouched.
func pinFreeHTTPPort(t *testing.T, dir string) string {
	t.Helper()
	port := freeTCPPort(t)
	setConfigPort(t, filepath.Join(dir, "keyorix.yaml"), port)
	return port
}

// startServerInDir starts the server in dir and returns the HTTP port it is
// configured on once it has bound. The port in the config was free when it was
// picked; a bind failure moves the config to a fresh one and starts the server
// again (bootRetryingBind), so callers must use the returned port. A server
// that did not bind for another reason is left as it is for waitForHealth to
// report with the log.
func startServerInDir(t *testing.T, bin, dir string, env []string) string {
	t.Helper()
	port, _ := bootRetryingBind(t, dir, func() (string, bool) {
		logPath := filepath.Join(dir, "server.log")
		logFile, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin)
		cmd.Dir = dir
		cmd.Env = append(append([]string(nil), env...), "KEYORIX_CONFIG_PATH=./keyorix.yaml")
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			t.Fatalf("start server: %v", err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			_ = logFile.Close()
		})
		log, ok := awaitBound(logPath, 0, nil, childBindWait)
		if !ok && logShowsBindFailure(log) {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		return log, ok
	})
	return port
}

func waitForHealth(t *testing.T, client *http.Client, url, dir string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	logBytes, _ := os.ReadFile(filepath.Join(dir, "server.log"))
	t.Fatalf("server never became healthy at %s (last: %v); server log:\n%s", url, lastErr, logBytes)
}

func getStatus(t *testing.T, client *http.Client, url, bearer string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestAdminInitSecureFiles_GeneratesOnlyMissingReferencedFiles: the container
// entrypoint's explicit opt-in (KEYORIX_INIT_SECURE_FILES=true) for an
// orchestrator-supplied config with absolute paths. It creates exactly the
// files the config references, with the extra DNS name, keeps them on a second
// run, and never writes the config or anything else.
func TestAdminInitSecureFiles_GeneratesOnlyMissingReferencedFiles(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := baseEnv(dir)
	tlsDir := filepath.Join(dir, "tls")
	cfg := fmt.Sprintf(`server:
  http:
    enabled: true
    port: "8080"
    tls:
      enabled: true
      cert_file: %[1]q
      key_file: %[2]q
    metrics_token_file: %[3]q
storage:
  type: sqlite
  database:
    path: keyorix.db
`, filepath.Join(tlsDir, "server.crt"), filepath.Join(tlsDir, "server.key"), filepath.Join(tlsDir, "metrics_token"))
	// The orchestrated config is named by KEYORIX_CONFIG_PATH (as in a
	// container); a decoy ./keyorix.yaml with no TLS must not be what
	// --secure-files reads (init's own default path). Found on the e2e VM: the
	// compose backend generated nothing.
	cfgPath := filepath.Join(dir, "orchestrated.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keyorix.yaml"), []byte("server:\n  http:\n    enabled: true\n    port: \"8080\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envWithPath := append(append([]string(nil), env...), "KEYORIX_CONFIG_PATH=./orchestrated.yaml")

	if out, err := runAdmin(t, bin, dir, env, "init", "--secure-files", "--config", "./missing.yaml"); err == nil {
		t.Fatalf("--secure-files without an existing config succeeded:\n%s", out)
	}

	out, err := runAdmin(t, bin, dir, envWithPath, "init", "--secure-files", "--tls-dns-name", "backend")
	if err != nil {
		t.Fatalf("admin init --secure-files: %v\n%s", err, out)
	}
	first := map[string][]byte{}
	for _, name := range []string{"server.crt", "server.key", "metrics_token"} {
		p := filepath.Join(tlsDir, name)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("--secure-files did not create %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %04o, want 0600", name, info.Mode().Perm())
		}
		first[name], _ = os.ReadFile(p)
	}
	if strings.Contains(out, strings.TrimSpace(string(first["metrics_token"]))) || strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("--secure-files printed secret material:\n%s", out)
	}
	block, _ := pem.Decode(first["server.crt"])
	if block == nil {
		t.Fatal("server.crt is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("backend"); err != nil {
		t.Errorf("generated certificate does not cover --tls-dns-name backend: %v", err)
	}
	if raw, _ := os.ReadFile(cfgPath); string(raw) != cfg {
		t.Error("--secure-files changed the config")
	}
	for _, rel := range []string{"keyorix.db", "keys", "certs", "secrets"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
			t.Errorf("--secure-files created %s; it must only generate the referenced files", rel)
		}
	}

	if out, err := runAdmin(t, bin, dir, env, "init", "--secure-files", "--config", "./orchestrated.yaml"); err != nil {
		t.Fatalf("second --secure-files run: %v\n%s", err, out)
	}
	for name, want := range first {
		if got, _ := os.ReadFile(filepath.Join(tlsDir, name)); string(got) != string(want) {
			t.Errorf("second --secure-files run replaced %s", name)
		}
	}
}
