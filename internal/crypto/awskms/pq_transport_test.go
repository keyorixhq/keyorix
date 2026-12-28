package awskms

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/fipsrerun"
)

// TestAWSKMS_New_NegotiatesX25519MLKEM768 drives the real New (LoadDefaultConfig,
// kms.NewFromConfig, the DescribeKey call that resolves the key ARN) against a
// local Go-default TLS server standing in for the KMS endpoint, and asserts the
// group the KMS client negotiated. The KMS path carries the wrapped KEK, so its
// key exchange must stay hybrid post-quantum; the _FIPS sibling checks it in Go's
// FIPS 140-3 mode, where aws-sdk-go-v2's default transport negotiates P-384.
func TestAWSKMS_New_NegotiatesX25519MLKEM768(t *testing.T) {
	fipsrerun.LogMode(t)
	var mu sync.Mutex
	var groups []tls.CurveID
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		groups = append(groups, r.TLS.CurveID)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"KeyMetadata":{"KeyId":"pq-test","Arn":"arn:aws:kms:eu-west-1:111122223333:key/pq-test"}}`))
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTESTONLY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-only-secret")
	t.Setenv("AWS_CA_BUNDLE", ca)
	t.Setenv("AWS_ENDPOINT_URL_KMS", srv.URL)

	c, err := New(context.Background(), "alias/pq-test", nil, false, nil)
	if err != nil {
		t.Fatalf("New against the local KMS endpoint: %v", err)
	}
	if got := c.(*client).keyID; got != "arn:aws:kms:eu-west-1:111122223333:key/pq-test" {
		t.Fatalf("resolved key ARN = %q: the request did not reach the test endpoint", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(groups) == 0 {
		t.Fatal("the test KMS endpoint saw no request")
	}
	for _, g := range groups {
		if g != tls.X25519MLKEM768 {
			t.Fatalf("KMS client negotiated %v, want X25519MLKEM768", g)
		}
	}
}

func TestAWSKMS_New_NegotiatesX25519MLKEM768_FIPS(t *testing.T) {
	for _, mode := range []string{"on", "only"} {
		t.Run(mode, func(t *testing.T) { fipsrerun.Run(t, "TestAWSKMS_New_NegotiatesX25519MLKEM768", mode) })
	}
}
