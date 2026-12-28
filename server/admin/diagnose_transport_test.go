// diagnose_transport_test.go -- DIAGNOSE-BOOT-PARITY-1 (#5161): `admin diagnose`
// runs the listener refusals the server's boot path runs (server/main.go:
// checkTransportTLSPosture, enforceCleartextRule), instead of ending with "All
// startup checks ... passed" on a config the server refuses to start with.
//
// The expected text is built from the servercert helpers boot uses, never copied.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

const transportFailPrefix = "[FAIL] transport security: "

// writeTransportDiagnoseConfig writes a keyless (encryption off, with the opt-out
// boot requires) local-SQLite
// config whose HTTP listener is described by httpYAML (the lines under
// `server.http:`, 6-space indented), and points the diagnose command at it.
func writeTransportDiagnoseConfig(t *testing.T, httpYAML, extraServerYAML string) *config.Config {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	dir := t.TempDir()
	chdirTest(t, dir)
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	content := fmt.Sprintf(`storage:
  type: local
  database:
    path: %s
  encryption:
    enabled: false
    insecure_disable_encryption_at_rest: true
server:
  http:
%s
  grpc:
    enabled: false
%s`, filepath.Join(dir, "secrets.db"), httpYAML, extraServerYAML)
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0o600))
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })
	configPathFlag = cfgPath
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	return cfg
}

func runDiagnoseForTest(t *testing.T) (string, error) {
	t.Helper()
	return captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
}

// TestDiagnose_RefusesCleartextOnTheNetwork is #5161: an `admin init --dev`
// config (no TLS) with server.http.host 0.0.0.0 is refused at boot (exit 78),
// so diagnose must fail with the same text and not claim every check passed.
func TestDiagnose_RefusesCleartextOnTheNetwork(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, "    enabled: true\n    host: 0.0.0.0\n    port: \"8080\"", "")
	want := servercert.CleartextRuleError(servercert.CleartextOnNetwork(cfg))
	require.Error(t, want, "premise: boot refuses this config")

	out, err := runDiagnoseForTest(t)
	require.Error(t, err, "diagnose must fail where boot refuses; output:\n%s", out)
	require.Contains(t, out, transportFailPrefix+want.Error())
	require.Contains(t, err.Error(), want.Error())
	require.NotContains(t, out, "All startup checks", "must not claim a pass when a check failed")
	require.Contains(t, out, "transport security", "the closing line names the failing check")
}

// TestDiagnose_RefusesLoopbackNamesOnTheNetwork: a certificate whose names are
// loopback-only on a network bind is refused in every mode.
func TestDiagnose_RefusesLoopbackNamesOnTheNetwork(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, "    enabled: true\n    host: 0.0.0.0\n    port: \"8080\"\n    tls:\n      enabled: true\n      cert_file: server.crt\n      key_file: server.key",
		"  certificates:\n    source: private-ca\n    names:\n      - localhost\n")
	want := servercert.LoopbackNamesOnNetwork(cfg)
	require.Error(t, want, "premise: boot refuses loopback-only names on a network bind")

	out, err := runDiagnoseForTest(t)
	require.Error(t, err)
	require.Contains(t, out, transportFailPrefix+want.Error())
	require.Contains(t, err.Error(), want.Error())
}

// TestDiagnose_TransportGreen: the shapes boot starts with keep diagnose green
// end to end (exit 0, the closing "passed" line).
func TestDiagnose_TransportGreen(t *testing.T) {
	for _, tc := range []struct{ name, http, extra string }{
		{"loopback cleartext", "    enabled: true\n    host: 127.0.0.1\n    port: \"8080\"", ""},
		{"localhost cleartext", "    enabled: true\n    host: localhost\n    port: \"8080\"", ""},
		{"listener disabled", "    enabled: false", ""},
		{"proxy mode on the network", "    enabled: true\n    host: 0.0.0.0\n    port: \"8080\"\n    trusted_proxies:\n      - 10.0.0.5", "  certificates:\n    source: proxy\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeTransportDiagnoseConfig(t, tc.http, tc.extra)
			require.NoError(t, servercert.JudgeCleartextRule(cfg, "v0.98.0", nil).Refusal, "premise: boot starts")

			out, err := runDiagnoseForTest(t)
			require.NoError(t, err, "output:\n%s", out)
			require.NotContains(t, out, transportFailPrefix)
			require.Contains(t, out, "[ OK ] transport security")
			require.Contains(t, out, "All startup checks that can fail this server's boot passed.")
		})
	}

	t.Run("TLS on the network", func(t *testing.T) {
		cfg := writeTransportDiagnoseConfig(t, "    enabled: true\n    host: 0.0.0.0\n    port: \"8080\"\n    tls:\n      enabled: true\n      cert_file: server.crt\n      key_file: server.key", "")
		require.NoError(t, servercert.JudgeCleartextRule(cfg, "v0.98.0", nil).Refusal, "premise: boot starts")
		// Other checks (the certificate itself) may fail here; only the transport line is judged.
		out, _ := runDiagnoseForTest(t)
		require.NotContains(t, out, transportFailPrefix)
		require.Contains(t, out, "[ OK ] transport security")
	})
}
