//go:build !noaws

package connect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/fipsrerun"
)

// TestAWSConnectorTransport_NegotiatesX25519MLKEM768 dials a Go-default TLS
// server through the transport the AWS Secrets Manager connector and the
// aws-iam rotation executor install (newConnectHardenedTransport over
// awsBaseTransport, as awsSMHTTPClient builds it; only the test server's root is
// added). docs/post-quantum-transport.md says outbound connectors offer the
// hybrid key exchange; the _FIPS sibling checks it in Go's FIPS 140-3 mode,
// where aws-sdk-go-v2's own default transport negotiates P-384 instead.
func TestAWSConnectorTransport_NegotiatesX25519MLKEM768(t *testing.T) {
	fipsrerun.LogMode(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	base := awsBaseTransport()
	base.TLSClientConfig.RootCAs = pool
	client := &http.Client{Transport: newConnectHardenedTransport(base), CheckRedirect: refuseRedirect}
	t.Cleanup(client.CloseIdleConnections)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET through the AWS connector transport: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated group = %v, want X25519MLKEM768", resp.TLS.CurveID)
	}
}

func TestAWSConnectorTransport_NegotiatesX25519MLKEM768_FIPS(t *testing.T) {
	for _, mode := range []string{"on", "only"} {
		t.Run(mode, func(t *testing.T) {
			fipsrerun.Run(t, "TestAWSConnectorTransport_NegotiatesX25519MLKEM768", mode)
		})
	}
}
