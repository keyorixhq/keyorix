//go:build !lean && !noaws

package rotation

import (
	"context"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/iam"
)

// TestAWSIAMProductionClientIsHardened pins that the client the executor builds without
// an injected newClient does not use the SDK's default HTTP client (issue #5620): it is
// the 200-only wrapper around the connect package's hardened client (redirects refused,
// post-decompression cap). It does not exercise a live exchange; the hostile replay does.
func TestAWSIAMProductionClientIsHardened(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "example")
	cl, err := NewAWSIAMExecutor("iam", "us-east-1", []string{"app_"}).client(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	hc := cl.(*iam.Client).Options().HTTPClient
	s, ok := hc.(status200Client)
	if !ok {
		t.Fatalf("IAM HTTP client is %T, want status200Client", hc)
	}
	inner, ok := s.inner.(*http.Client)
	if !ok || inner.CheckRedirect == nil {
		t.Fatalf("inner client %T is not the hardened connect client (no redirect policy)", s.inner)
	}
}
