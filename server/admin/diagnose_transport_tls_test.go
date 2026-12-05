// diagnose_transport_tls_test.go -- DIAGNOSE-BOOT-PARITY-1 item 3: boot's
// checkTransportTLSPosture refusal for a cleartext listener under
// security.require_transport_tls is a [FAIL] transport security line in diagnose.
// (A weak tls.allowed_ciphers entry never reaches it: config.Validate refuses it
// at "config parse", which diagnose already runs.) The text-for-text parity with boot is
// TestDiagnoseTransportTLSMatchesBoot in package server.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDiagnose_RefusesCleartextUnderRequireTransportTLS(t *testing.T) {
	writeTransportDiagnoseConfig(t, "    enabled: true\n    host: 127.0.0.1\n    port: \"8080\"", "security:\n  require_transport_tls: true\n")
	out, err := runDiagnoseForTest(t)
	require.Error(t, err, "output:\n%s", out)
	require.Contains(t, out, transportFailPrefix+"HTTP listener has no TLS but security.require_transport_tls is set")
	require.NotContains(t, out, "All startup checks")
}

func TestDiagnose_ProxyModeMeetsRequireTransportTLS(t *testing.T) {
	writeTransportDiagnoseConfig(t,
		"    enabled: true\n    host: 0.0.0.0\n    port: \"8080\"\n    trusted_proxies:\n      - 10.0.0.5",
		"  certificates:\n    source: proxy\nsecurity:\n  require_transport_tls: true\n")
	out, err := runDiagnoseForTest(t)
	require.NoError(t, err, "output:\n%s", out)
	require.NotContains(t, out, transportFailPrefix)
}
