package gcpsource

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// gcpTokenCanary stands for a server-supplied page token; it must never reach the error.
const gcpTokenCanary = "kx-gcp-token-canary-91ac"

// emptyPageServer answers every ListSecrets with no secrets and a next-page token: the form of
// a hostile endpoint that the real iterator keeps following inside a single Next() call.
type emptyPageServer struct {
	secretmanagerpb.UnimplementedSecretManagerServiceServer
	token func(call int64) string
	calls atomic.Int64
}

func (s *emptyPageServer) ListSecrets(context.Context, *secretmanagerpb.ListSecretsRequest) (*secretmanagerpb.ListSecretsResponse, error) {
	n := s.calls.Add(1)
	return &secretmanagerpb.ListSecretsResponse{NextPageToken: s.token(n)}, nil
}

// TestList_HostileEmptyPagesAreBounded runs List through the real Secret Manager client and its
// real iterator against a loopback gRPC server that returns only empty pages, once with a fresh
// token per page and once with the same token every time. List must stop on its own page cap or
// repeat check, well before the test deadline, with an error naming the source and the limit
// and without echoing the token.
func TestList_HostileEmptyPagesAreBounded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		token     func(call int64) string
		wantInErr string
		maxCalls  int64
	}{
		{"fresh-token-every-page", func(n int64) string { return fmt.Sprintf("%s-%d", gcpTokenCanary, n) }, fmt.Sprintf("more than %d list pages", maxListPages), maxListPages},
		{"same-token-every-page", func(int64) string { return gcpTokenCanary }, "repeated a page token", 2},
		{"token-returns-after-another", func(n int64) string { return fmt.Sprintf("%s-%d", gcpTokenCanary, n%2) }, "repeated a page token", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := &emptyPageServer{token: tc.token}
			gs := grpc.NewServer() // nosemgrep: go.grpc.security.grpc-server-insecure-connection.grpc-server-insecure-connection -- in-test hostile fake on 127.0.0.1 only, torn down with the test; no real traffic or secrets cross it
			secretmanagerpb.RegisterSecretManagerServiceServer(gs, srv)
			go func() { _ = gs.Serve(lis) }()
			t.Cleanup(gs.Stop)

			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			c := New(Config{ProjectID: "proj-1"})
			c.newClient = func(ctx context.Context) (gcpAPI, error) {
				cl, err := secretmanager.NewClient(ctx,
					option.WithEndpoint(lis.Addr().String()),
					option.WithoutAuthentication(),
					option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
				)
				if err != nil {
					return nil, err
				}
				return realClient{cl: cl}, nil
			}
			_, _, err = c.List(ctx)
			if err == nil {
				t.Fatal("List returned success on a listing that never ends")
			}
			if ctx.Err() != nil {
				t.Fatalf("List ran to the test deadline instead of stopping on its own (%d ListSecrets calls): %v", srv.calls.Load(), err)
			}
			if !strings.Contains(err.Error(), tc.wantInErr) || !strings.Contains(err.Error(), "gcp-secret-manager") {
				t.Fatalf("error does not name the source and the limit (want %q): %v", tc.wantInErr, err)
			}
			if strings.Contains(err.Error(), gcpTokenCanary) {
				t.Fatalf("a server-supplied page token was echoed into the error: %v", err)
			}
			if got := srv.calls.Load(); got > tc.maxCalls {
				t.Fatalf("List made %d ListSecrets calls, want at most %d", got, tc.maxCalls)
			}
		})
	}
}
