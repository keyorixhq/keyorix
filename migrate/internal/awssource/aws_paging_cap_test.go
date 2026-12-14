package awssource

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// tokenCanary stands for a server-supplied NextToken; it must never reach the returned error.
const tokenCanary = "kx-aws-token-canary-7d41e0"

// TestList_HostilePaginationIsBounded serves a NextToken chain that never ends: once with a
// fresh token on every page, once with the same token on every page. List must stop with an
// error that names the source and (for the page cap) the limit, without echoing the token. A
// deadline turns the pre-fix behaviour (following the chain until the context ends) into a
// failure instead of a hung test.
func TestList_HostilePaginationIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		token     func(n int64) string
		wantInErr string
		maxReqs   int64
	}{
		{"endless-fresh-tokens", func(n int64) string { return fmt.Sprintf("%s-%d", tokenCanary, n) }, fmt.Sprintf("more than %d pages", maxListPages), maxListPages},
		{"repeated-token", func(int64) string { return tokenCanary }, "repeated a pagination token", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reqs atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := reqs.Add(1)
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				_, _ = fmt.Fprintf(w, `{"SecretList":[],"NextToken":%q}`, tc.token(n))
			}))
			defer srv.Close()

			c := New(Config{Region: "us-east-1"})
			c.newClient = func(context.Context) (smAPI, error) {
				return secretsmanager.New(secretsmanager.Options{
					Region:           "us-east-1",
					BaseEndpoint:     aws.String(srv.URL),
					Credentials:      staticCreds{},
					HTTPClient:       srv.Client(),
					RetryMaxAttempts: 1,
				}), nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			_, _, err := c.List(ctx)
			if err == nil {
				t.Fatal("List returned success on a pagination chain that never ends")
			}
			if !strings.Contains(err.Error(), tc.wantInErr) || !strings.Contains(err.Error(), "aws-secrets-manager") {
				t.Fatalf("error does not name the source and the limit (want %q): %v", tc.wantInErr, err)
			}
			if strings.Contains(err.Error(), tokenCanary) {
				t.Fatalf("a server-supplied pagination token was echoed into the error: %v", err)
			}
			if got := reqs.Load(); got > tc.maxReqs {
				t.Fatalf("List made %d requests, want at most %d", got, tc.maxReqs)
			}
		})
	}
}
