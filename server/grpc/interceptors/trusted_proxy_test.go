package interceptors

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

// F-066-1: the gRPC listener applies the HTTP ClientIP rule. Forwarding metadata
// names the client only when the TCP peer is a configured trusted proxy; the
// X-Forwarded-For chain is walked right to left to the first untrusted hop.
func TestTrustedProxyInterceptor_SameRuleAsHTTP(t *testing.T) {
	trusted := []string{"10.0.0.0/8"}
	cases := []struct {
		name    string
		proxies []string
		peer    string
		md      metadata.MD
		want    string
	}{
		{"no trusted proxies: XFF ignored", nil, "203.0.113.9:5000",
			metadata.Pairs("x-forwarded-for", "198.51.100.1"), "203.0.113.9"},
		{"untrusted peer: XFF ignored (spoof)", trusted, "203.0.113.9:5000",
			metadata.Pairs("x-forwarded-for", "198.51.100.1"), "203.0.113.9"},
		{"trusted peer: client from XFF", trusted, "10.1.2.3:5000",
			metadata.Pairs("x-forwarded-for", "198.51.100.1"), "198.51.100.1"},
		{"trusted peer: spoofed leftmost entry skipped", trusted, "10.1.2.3:5000",
			metadata.Pairs("x-forwarded-for", "1.1.1.1, 198.51.100.1, 10.9.9.9"), "198.51.100.1"},
		{"trusted peer: x-real-ip when no XFF", trusted, "10.1.2.3:5000",
			metadata.Pairs("x-real-ip", "198.51.100.7"), "198.51.100.7"},
		{"trusted peer, no forwarding metadata: peer kept", trusted, "10.1.2.3:5000",
			metadata.MD{}, "10.1.2.3"},
		{"trusted peer, only trusted hops: peer kept", trusted, "10.1.2.3:5000",
			metadata.Pairs("x-forwarded-for", "10.4.4.4"), "10.1.2.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := net.ResolveTCPAddr("tcp", tc.peer)
			if err != nil {
				t.Fatal(err)
			}
			ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: addr})
			ctx = metadata.NewIncomingContext(ctx, tc.md)

			var unaryIP string
			_, _ = TrustedProxyInterceptor(tc.proxies)(ctx, nil, &grpc.UnaryServerInfo{},
				func(ctx context.Context, _ any) (any, error) { unaryIP = PeerIP(ctx); return nil, nil })
			assert.Equal(t, tc.want, unaryIP, "unary")

			var streamIP string
			_ = StreamTrustedProxyInterceptor(tc.proxies)(nil, &fakeServerStream{ctx: ctx}, &grpc.StreamServerInfo{},
				func(_ any, ss grpc.ServerStream) error { streamIP = PeerIP(ss.Context()); return nil })
			assert.Equal(t, tc.want, streamIP, "stream")
		})
	}
}
