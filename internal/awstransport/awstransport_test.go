package awstransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"

	"github.com/keyorixhq/keyorix/internal/testutil/fipsrerun"
)

// TestHTTPClient_NegotiatesX25519MLKEM768 dials a Go-default TLS server (it
// offers the hybrid first) through HTTPClient and asserts the negotiated group.
// TestHTTPClient_NegotiatesX25519MLKEM768_FIPS runs it again in FIPS mode,
// where the SDK's own default would negotiate P-384.
func TestHTTPClient_NegotiatesX25519MLKEM768(t *testing.T) {
	fipsrerun.LogMode(t)
	t.Logf("SDK default CurvePreferences in this mode: %v",
		awshttp.NewBuildableClient().GetTransport().TLSClientConfig.CurvePreferences)

	if got := Transport().TLSClientConfig.CurvePreferences; got != nil {
		t.Fatalf("Transport().TLSClientConfig.CurvePreferences = %v, want nil (Go defaults)", got)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	client := HTTPClient().WithTransportOptions(func(tr *http.Transport) { tr.TLSClientConfig.RootCAs = pool })

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET through awstransport.HTTPClient: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated group = %v, want X25519MLKEM768", resp.TLS.CurveID)
	}
}

func TestHTTPClient_NegotiatesX25519MLKEM768_FIPS(t *testing.T) {
	for _, mode := range []string{"on", "only"} {
		t.Run(mode, func(t *testing.T) { fipsrerun.Run(t, "TestHTTPClient_NegotiatesX25519MLKEM768", mode) })
	}
}

// TestLoadOption_ConfigCarriesTheClient pins that LoadDefaultConfig with
// LoadOption hands the cleared client to every client built from the config
// (and to its credential providers), including when AWS_CA_BUNDLE makes the
// SDK rebuild the transport to add the bundle's roots.
func TestLoadOption_ConfigCarriesTheClient(t *testing.T) {
	isolateAWSEnv(t)
	for _, withCABundle := range []bool{false, true} {
		if withCABundle {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			t.Cleanup(srv.Close)
			t.Setenv("AWS_CA_BUNDLE", writeCAPEM(t, srv.Certificate()))
		}
		cfg, err := awsconfig.LoadDefaultConfig(context.Background(), LoadOption())
		if err != nil {
			t.Fatalf("LoadDefaultConfig (ca bundle %v): %v", withCABundle, err)
		}
		bc, ok := cfg.HTTPClient.(*awshttp.BuildableClient)
		if !ok {
			t.Fatalf("cfg.HTTPClient is %T, want *awshttp.BuildableClient", cfg.HTTPClient)
		}
		tr := bc.GetTransport()
		if tr.TLSClientConfig.CurvePreferences != nil {
			t.Errorf("ca bundle %v: CurvePreferences = %v, want nil", withCABundle, tr.TLSClientConfig.CurvePreferences)
		}
		if withCABundle && tr.TLSClientConfig.RootCAs == nil {
			t.Errorf("AWS_CA_BUNDLE was not applied to the transport")
		}
	}
}

// isolateAWSEnv keeps LoadDefaultConfig away from the developer's own AWS
// files, profile and instance metadata.
func isolateAWSEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTESTONLY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-only-secret")
	t.Setenv("AWS_CA_BUNDLE", "")
}

func writeCAPEM(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
