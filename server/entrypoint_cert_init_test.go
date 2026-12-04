package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ADR-126 2.2: KEYORIX_CERT_SOURCE makes the container entrypoint write a new
// config with `admin init --certificates ...`. These tests run the shipped
// cert_init function from entrypoint.sh (not a copy) with a stand-in server binary
// that records the arguments and the environment it was given.
//
// Not covered: the real `admin init` behind it (admin_init_certificates_test.go
// covers that with the real binary) and a container run (pending e2e VM).

func certInitShell(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("entrypoint.sh")
	require.NoError(t, err)
	s := string(b)
	begin := strings.Index(s, "# --- BEGIN cert_init")
	end := strings.Index(s, "# --- END cert_init ---")
	require.True(t, begin >= 0 && end > begin, "cert_init markers missing from entrypoint.sh")
	return s[begin:end]
}

// runCertInit runs cert_init with env and returns the exit status, the combined
// output, and the arguments (one per line) the stand-in binary received; the
// stand-in's environment dump is in envDump.
func runCertInit(t *testing.T, configExists bool, env ...string) (rc int, out string, args []string, envDump string) {
	t.Helper()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	envFile := filepath.Join(dir, "env")
	bin := filepath.Join(dir, "fake-keyorix-server")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+argsFile+"\nenv > "+envFile+"\n"), 0o700))
	cfg := filepath.Join(dir, "keyorix.yaml")
	if configExists {
		require.NoError(t, os.WriteFile(cfg, []byte("x: y\n"), 0o600))
	}
	cmd := exec.Command("sh", "-c", "set -e\n"+certInitShell(t)+"\ncert_init\necho reached-after")
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "_kx_server_bin=" + bin, "KEYORIX_CONFIG_PATH=" + cfg}, env...)
	o, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else {
		require.NoError(t, err)
	}
	if raw, rerr := os.ReadFile(argsFile); rerr == nil { //nolint:gosec // test-generated path
		args = strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	}
	if raw, rerr := os.ReadFile(envFile); rerr == nil { //nolint:gosec // test-generated path
		envDump = string(raw)
	}
	return rc, string(o), args, envDump
}

func TestEntrypointCertInit_MapsTheVariablesToInitOptions(t *testing.T) {
	rc, out, args, _ := runCertInit(t, false,
		"KEYORIX_CERT_SOURCE=private-ca",
		"KEYORIX_TLS_DNS_NAMES=keyorix.lab.example 10.20.0.5",
		"KEYORIX_CA_ROOT_KEY=export",
		"KEYORIX_CA_ROOT_KEY_EXPORT_PATH=/media/usb/keyorix-root.key",
	)
	require.Equal(t, 0, rc, out)
	require.Equal(t, "admin", args[0])
	require.Equal(t, "init", args[1])
	joined := strings.Join(args[2:], " ")
	assert.Contains(t, joined, "--certificates private-ca")
	assert.Contains(t, joined, "--name keyorix.lab.example --name 10.20.0.5")
	assert.Contains(t, joined, "--root-key export")
	assert.Contains(t, joined, "--root-key-export-path /media/usb/keyorix-root.key")
	assert.Contains(t, out, "reached-after")
}

func TestEntrypointCertInit_ProxyAndBYOVariables(t *testing.T) {
	rc, out, args, _ := runCertInit(t, false,
		"KEYORIX_CERT_SOURCE=proxy", "KEYORIX_TRUSTED_PROXIES=10.0.0.0/24 192.0.2.7")
	require.Equal(t, 0, rc, out)
	assert.Contains(t, strings.Join(args, " "), "--trusted-proxy 10.0.0.0/24 --trusted-proxy 192.0.2.7")

	rc, out, args, _ = runCertInit(t, false, "KEYORIX_CERT_SOURCE=byo", "KEYORIX_TLS_DNS_NAMES=keyorix.lab.example",
		"KEYORIX_BYO_CERT_FILE=/certs/s.crt", "KEYORIX_BYO_KEY_FILE=/certs/s.key", "KEYORIX_BYO_CA_BUNDLE_FILE=/certs/ca.pem")
	require.Equal(t, 0, rc, out)
	assert.Contains(t, strings.Join(args, " "), "--byo-cert-file /certs/s.crt --byo-key-file /certs/s.key --byo-ca-bundle-file /certs/ca.pem")
}

// A glob character in a list variable reaches init as itself (init then refuses
// it in plain words), never as the files it would match in the working directory.
func TestEntrypointCertInit_ListValuesAreNotGlobbed(t *testing.T) {
	rc, out, args, _ := runCertInit(t, false,
		"KEYORIX_CERT_SOURCE=private-ca", "KEYORIX_TLS_DNS_NAMES=*.go", "KEYORIX_TRUSTED_PROXIES=*")
	require.Equal(t, 0, rc, out)
	joined := strings.Join(args, " ")
	assert.Contains(t, joined, "--name *.go --trusted-proxy *")
	assert.NotContains(t, joined, "entrypoint_cert_init_test.go", "a name was expanded against the working directory")
}

func TestEntrypointCertInit_PassphraseIsNeverAnArgument(t *testing.T) {
	const secret = "correct-horse-battery-staple-9"
	rc, out, args, env := runCertInit(t, false,
		"KEYORIX_CERT_SOURCE=private-ca", "KEYORIX_CA_ROOT_KEY_PASSPHRASE="+secret)
	require.Equal(t, 0, rc, out)
	assert.NotContains(t, strings.Join(args, " "), secret, "the passphrase must not reach the command line (it would show in ps)")
	assert.NotContains(t, out, secret, "the passphrase must not be echoed")
	assert.Contains(t, env, "KEYORIX_CA_ROOT_KEY_PASSPHRASE="+secret, "the passphrase stays in the environment for the server")
}

func TestEntrypointCertInit_ExistingConfigIsKeptAndSaid(t *testing.T) {
	rc, out, args, _ := runCertInit(t, true, "KEYORIX_CERT_SOURCE=private-ca")
	require.Equal(t, 0, rc, out)
	assert.Nil(t, args, "init must not run against an existing config")
	assert.Contains(t, out, "already exists")
	assert.Contains(t, out, "KEYORIX_CERT_SOURCE=private-ca ignored")
}

func TestEntrypointCertInit_NeedsAConfigPath(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("sh", "-c", "set -e\n"+certInitShell(t)+"\ncert_init\necho reached-after")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "_kx_server_bin=" + filepath.Join(dir, "none"), "KEYORIX_CERT_SOURCE=private-ca"}
	o, err := cmd.CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(o), "KEYORIX_CONFIG_PATH")
	assert.NotContains(t, string(o), "reached-after")
}
