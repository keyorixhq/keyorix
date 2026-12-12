package interceptors

import (
	"context"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"github.com/keyorixhq/keyorix/server/middleware"
)

// TrustedProxyInterceptor applies the HTTP ClientIP rule to gRPC (F-066-1): when
// the TCP peer is listed in server.grpc.trusted_proxies, the call's peer address
// is replaced with the client named by its x-forwarded-for / x-real-ip metadata
// (X-Forwarded-For walked right to left, first untrusted hop). Otherwise, and
// always when the list is empty, the TCP peer stays, so PeerIP, the token IP
// allowlist and the rate limiter see the same address the HTTP server would.
// It must run before anything that reads PeerIP.
func TrustedProxyInterceptor(trustedProxies []string) grpc.UnaryServerInterceptor {
	trusted := middleware.ParseTrustedProxies(trustedProxies)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(withForwardedPeer(ctx, trusted), req)
	}
}

// StreamTrustedProxyInterceptor is TrustedProxyInterceptor for streams.
func StreamTrustedProxyInterceptor(trustedProxies []string) grpc.StreamServerInterceptor {
	trusted := middleware.ParseTrustedProxies(trustedProxies)
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		if fwd := withForwardedPeer(ctx, trusted); fwd != ctx {
			ss = &wrappedServerStream{ServerStream: ss, ctx: fwd}
		}
		return handler(srv, ss)
	}
}

// withForwardedPeer returns ctx with its peer address replaced by the forwarded
// client IP, or ctx unchanged when the peer is not a trusted proxy.
func withForwardedPeer(ctx context.Context, trusted []*net.IPNet) context.Context {
	if len(trusted) == 0 {
		return ctx
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ctx
	}
	md, _ := metadata.FromIncomingContext(ctx)
	ip := net.ParseIP(middleware.ClientIPForPeer(p.Addr.String(), md.Get("x-forwarded-for"), md.Get("x-real-ip"), trusted))
	if ip == nil {
		return ctx
	}
	fwd := *p
	fwd.Addr = &net.TCPAddr{IP: ip}
	return peer.NewContext(ctx, &fwd)
}
