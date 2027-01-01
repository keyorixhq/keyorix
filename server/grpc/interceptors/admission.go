package interceptors

import (
	"context"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
)

// streamOpenHold bounds how long a stream holds its admission slot: the slot
// covers the open (authentication, the first lookups) and is released at the
// stream's first message, its end, or after this long, whichever comes first.
// A long-lived stream holds no slot (ADR-142 section 4).
const streamOpenHold = 2 * time.Second

// AdmissionInterceptor is the gRPC unary half of the ADR-142 per-replica
// in-flight limit, the same limit as the REST Admission middleware (one Limiter
// per config). Chain it after AuthInterceptor and GRPCRateLimitInterceptor: a
// call with no principal takes no slot. A call over the limit waits at most
// server.admission.max_wait and is otherwise answered Unavailable with a
// retry-after trailer, without running the handler; an admitted call's context
// is untouched. Narrowing and emergency RPCs are never refused. A no-op unless
// server.admission.enabled.
func AdmissionInterceptor(cfg *config.AdmissionConfig) grpc.UnaryServerInterceptor {
	l := admission.For(cfg)
	if l == nil {
		return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			return handler(ctx, req)
		}
	}
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if GetUserFromGRPCContext(ctx) == nil {
			return handler(ctx, req)
		}
		release, err := grpcAdmit(ctx, l, info.FullMethod)
		if err != nil {
			return nil, err
		}
		defer release()
		return handler(ctx, req)
	}
}

// StreamAdmissionInterceptor is the stream half: a stream asks for a slot at
// open and gives it back at its first message, its end, or streamOpenHold after
// open, so it never holds one for its lifetime.
func StreamAdmissionInterceptor(cfg *config.AdmissionConfig) grpc.StreamServerInterceptor {
	l := admission.For(cfg)
	if l == nil {
		return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			return handler(srv, ss)
		}
	}
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if GetUserFromGRPCContext(ss.Context()) == nil {
			return handler(srv, ss)
		}
		release, err := grpcAdmit(ss.Context(), l, info.FullMethod)
		if err != nil {
			return err
		}
		t := time.AfterFunc(streamOpenHold, release)
		defer t.Stop()
		defer release()
		return handler(srv, &admissionStream{ServerStream: ss, release: release})
	}
}

func grpcAdmit(ctx context.Context, l *admission.Limiter, fullMethod string) (func(), error) {
	release, refused := l.Admit(ctx, admission.GRPC, admission.ClassifyGRPC(fullMethod))
	if refused != admission.Admitted {
		_ = grpc.SetTrailer(ctx, metadata.Pairs("retry-after", strconv.Itoa(l.RetryAfterSeconds())))
		return nil, status.Error(codes.Unavailable, admission.Message)
	}
	return release, nil
}

// admissionStream releases the stream's slot at its first message either way.
type admissionStream struct {
	grpc.ServerStream
	release func()
}

func (s *admissionStream) SendMsg(m any) error {
	s.release()
	return s.ServerStream.SendMsg(m)
}

func (s *admissionStream) RecvMsg(m any) error {
	err := s.ServerStream.RecvMsg(m)
	s.release()
	return err
}
