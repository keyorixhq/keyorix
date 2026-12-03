package admin

// ADR-126 PR-5: the server's own certificate in `admin validate --posture`
// (section 2.12) and in `admin diagnose`'s tls section (section 2.11).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func certReport(source string, findings ...servercert.Finding) servercert.Report {
	return servercert.Report{Source: source, Findings: findings}
}

// TestCertificatePosture_KindsCount: a pair the server would refuse and a byo
// certificate inside 30 days are deviations; advisory lines are warnings that
// never count; facts and not-checked lines are informational.
func TestCertificatePosture_KindsCount(t *testing.T) {
	report := &postureReport{}
	applyCertificateReport(certReport("byo",
		servercert.Finding{Kind: servercert.KindInfo, Text: "certificate source: byo"},
		servercert.Finding{Kind: servercert.KindRefused, Text: "the certificate does not cover 10.20.0.5"},
		servercert.Finding{Kind: servercert.KindExpiring, Text: "the certificate expires in 12 days"},
		servercert.Finding{Kind: servercert.KindAdvisory, Text: "the clock is implausible"},
		servercert.Finding{Kind: servercert.KindNotChecked, Text: "TLS terminated at proxy"},
	), report)

	require.Len(t, report.deviations, 2)
	for _, d := range report.deviations {
		assert.Equal(t, "tls-certificate", d.category)
		assert.Equal(t, originExplicit, d.origin)
	}
	assert.Contains(t, report.deviations[0].detail, "does not cover 10.20.0.5")
	assert.Contains(t, report.deviations[1].detail, "expires in 12 days")
	require.Len(t, report.warnings, 1)
	assert.Contains(t, report.warnings[0], "the clock is implausible")
	assert.Len(t, report.informational, 2)
}

// TestCertificatePosture_LegacyNeverDeviates: with the block absent the
// certificate checks are informational in this release (ADR-126 2.8), even for
// an expired legacy certificate on a network bind.
func TestCertificatePosture_LegacyNeverDeviates(t *testing.T) {
	cfg := legacyExpiredTLSConfig(t)
	report := &postureReport{}
	collectServerCertificatePosture(cfg, report)
	assert.Empty(t, report.deviations)
	assert.True(t, containsLine(report.informational, "certificate source not declared"), "info: %q", report.informational)
	assert.True(t, containsLine(report.warnings, "expired on"), "warnings: %q", report.warnings)
}

// TestDiagnoseTLS_Lines: every finding is printed with its status, and only a
// refusal fails the command.
func TestDiagnoseTLS_Lines(t *testing.T) {
	out, err := captureStdout(t, func() error {
		return printCertificateReport(certReport("byo",
			servercert.Finding{Kind: servercert.KindInfo, Text: "certificate source: byo"},
			servercert.Finding{Kind: servercert.KindExpiring, Text: "expires in 12 days"},
			servercert.Finding{Kind: servercert.KindNotChecked, Text: "not observable"},
		))
	})
	require.NoError(t, err, "no refusal: diagnose must not fail")
	for _, want := range []string{"[ OK ] tls: certificate source: byo", "[WARN] tls: expires in 12 days", "[SKIP] tls: not observable"} {
		assert.Contains(t, out, want)
	}

	out, err = captureStdout(t, func() error {
		return printCertificateReport(certReport("byo",
			servercert.Finding{Kind: servercert.KindRefused, Text: "the certificate has only a common name"},
		))
	})
	require.Error(t, err)
	assert.Contains(t, out, "[FAIL] tls: the certificate has only a common name")
	assert.Contains(t, err.Error(), "only a common name")
}

// TestDiagnoseTLS_LegacyExpiredIsAWarning drives diagnoseTLS on a real file:
// an expired legacy certificate is a [WARN] (the listener still starts on it
// today), with the "listens on 0.0.0.0 but names only localhost" line.
func TestDiagnoseTLS_LegacyExpiredIsAWarning(t *testing.T) {
	cfg := legacyExpiredTLSConfig(t)
	out, err := captureStdout(t, func() error { return diagnoseTLS(cfg) })
	require.NoError(t, err)
	assert.Contains(t, out, "[ OK ] tls: certificate source not declared")
	assert.Contains(t, out, "[WARN] tls:")
	assert.Contains(t, out, "expired on")
	assert.Contains(t, out, "listens on 0.0.0.0 but its certificate names only localhost")
}

func containsLine(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// legacyExpiredTLSConfig: no server.certificates block, an HTTP TLS listener on
// 0.0.0.0 serving a localhost-only certificate that expired yesterday.
func legacyExpiredTLSConfig(t *testing.T) *config.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().AddDate(-1, 0, 0),
		NotAfter:     time.Now().AddDate(0, 0, -1),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	certFile := filepath.Join(t.TempDir(), "server.crt")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	cfg := &config.Config{}
	cfg.Server.HTTP.Enabled = true
	cfg.Server.HTTP.Host = "0.0.0.0"
	cfg.Server.HTTP.TLS = config.TLSConfig{Enabled: true, CertFile: certFile, KeyFile: certFile + ".key"}
	return cfg
}
