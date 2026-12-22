package interceptors

import (
	"context"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// nulExemptFields names, in one place, the string fields that may carry a NUL
// character: the secret value payloads. They are opaque and encrypted before they are
// stored, never matched or kept as text, so a NUL in them is payload (the gRPC half of
// REST's secretValueBodyRoute, server/http/nul_input.go). Every other string field of
// every message, nested or not, is screened.
//
// Keyed by message full name, then field name; the value is the reason. A new string
// field on one of these messages is screened by default; nul_input_test.go
// (TestNULExemptMessagesStringFieldsAreReviewed) fails until it is listed there as
// either exempt or screened, so adding a field to an exempt message is a reviewed act.
var nulExemptFields = map[protoreflect.FullName]map[protoreflect.Name]string{
	"keyorix.v1.CreateSecretRequest": {"value": "secret value payload, encrypted before storage"},
	"keyorix.v1.UpdateSecretRequest": {"value": "secret value payload, encrypted before storage"},
}

// NULInputInterceptor answers InvalidArgument for a NUL character (U+0000) in any
// string field of an authenticated request: nested messages, repeated fields, map keys
// and map values. It is the gRPC counterpart of the REST RejectNULInput middleware
// (INV-GRPC-nul-input-refused-before-handler): PostgreSQL cannot store a NUL in text
// (SQLSTATE 22021), so a NUL that reached storage answered Internal for what is a
// malformed request, and only on that backend.
//
// It must be chained AFTER AuthInterceptor, so a caller without credentials still gets
// Unauthenticated and learns nothing from the screen, and before the handler. A request
// with no authenticated principal on its context (the public health probes) is passed
// on untouched, as REST leaves probes outside /api/v1 unscreened.
//
// The status text names the field path (field names only: never a map key, an index or
// the value), so the answer cannot echo the input.
func NULInputInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if GetUserFromGRPCContext(ctx) != nil {
			if err := screenNUL(req); err != nil {
				return nil, err
			}
		}
		return handler(ctx, req)
	}
}

// StreamNULInputInterceptor is the stream form: every message the handler receives is
// screened as it is read, so a NUL in the tenth message of a client stream is refused
// like one in the first.
func StreamNULInputInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if GetUserFromGRPCContext(stream.Context()) == nil {
			return handler(srv, stream)
		}
		return handler(srv, &nulScreenedStream{ServerStream: stream})
	}
}

type nulScreenedStream struct{ grpc.ServerStream }

func (s *nulScreenedStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	return screenNUL(m)
}

// screenNUL returns the InvalidArgument status for a NUL in a screened string field of
// msg, nil when there is none. A message that cannot be inspected is refused: the
// screen fails closed.
func screenNUL(msg any) error {
	pm, ok := msg.(proto.Message)
	if !ok {
		if msg == nil {
			return nil
		}
		return status.Error(codes.Internal, "request could not be validated")
	}
	if path, found := findNUL(pm.ProtoReflect(), ""); found {
		return status.Error(codes.InvalidArgument, "request contains a NUL character in field "+path)
	}
	return nil
}

// findNUL walks the populated fields of m and returns the dotted path of the first
// screened string field holding a NUL.
func findNUL(m protoreflect.Message, prefix string) (string, bool) {
	exempt := nulExemptFields[m.Descriptor().FullName()]
	var path string
	var found bool
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if _, ok := exempt[fd.Name()]; ok {
			return true
		}
		name := prefix + string(fd.Name())
		switch {
		case fd.IsMap():
			path, found = mapHasNUL(fd, v.Map(), name)
		case fd.IsList():
			path, found = listHasNUL(fd, v.List(), name)
		default:
			path, found = valueHasNUL(fd.Kind(), v, name)
		}
		return !found
	})
	return path, found
}

func mapHasNUL(fd protoreflect.FieldDescriptor, mp protoreflect.Map, name string) (string, bool) {
	var path string
	var found bool
	mp.Range(func(k protoreflect.MapKey, v protoreflect.Value) bool {
		if fd.MapKey().Kind() == protoreflect.StringKind && strings.ContainsRune(k.String(), 0) {
			path, found = name, true
			return false
		}
		path, found = valueHasNUL(fd.MapValue().Kind(), v, name)
		return !found
	})
	return path, found
}

func listHasNUL(fd protoreflect.FieldDescriptor, l protoreflect.List, name string) (string, bool) {
	for i := range l.Len() {
		if path, found := valueHasNUL(fd.Kind(), l.Get(i), name); found {
			return path, true
		}
	}
	return "", false
}

func valueHasNUL(kind protoreflect.Kind, v protoreflect.Value, name string) (string, bool) {
	switch kind {
	case protoreflect.StringKind:
		return name, strings.ContainsRune(v.String(), 0)
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return findNUL(v.Message(), name+".")
	}
	return "", false
}
