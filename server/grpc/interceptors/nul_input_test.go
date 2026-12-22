package interceptors

import (
	"context"
	"io"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

const nulMarker = "CONTENT-MUST-NOT-ECHO"

func authedCtx() context.Context {
	return context.WithValue(context.Background(), userContextKey, &UserContext{UserID: 1, Username: "u"})
}

// TestNULInput_FieldScreen: a NUL in any string field is InvalidArgument naming the
// field and never the content; the secret value payloads are the only exemption.
func TestNULInput_FieldScreen(t *testing.T) {
	nul := nulMarker + "\x00"
	nested, err := structpb.NewStruct(map[string]any{"outer": map[string]any{"inner": nul}})
	require.NoError(t, err)
	nestedKey, err := structpb.NewStruct(map[string]any{nul: "x"})
	require.NoError(t, err)

	cases := []struct {
		name      string
		req       proto.Message
		wantField string // "" = accepted
	}{
		{"plain field", &pb.CreateSecretRequest{Name: nul}, "name"},
		{"clean request", &pb.CreateSecretRequest{Name: "ok", Value: "v", Tags: []string{"a"}, Metadata: map[string]string{"k": "v"}}, ""},
		{"repeated element", &pb.CreateSecretRequest{Name: "ok", Tags: []string{"a", nul}}, "tags"},
		{"map key", &pb.CreateSecretRequest{Name: "ok", Metadata: map[string]string{nul: "v"}}, "metadata"},
		{"map value", &pb.CreateSecretRequest{Name: "ok", Metadata: map[string]string{"k": nul}}, "metadata"},
		{"create value exempt", &pb.CreateSecretRequest{Name: "ok", Value: nul}, ""},
		{"update value exempt", &pb.UpdateSecretRequest{Id: 1, Value: proto.String(nul)}, ""},
		{"update tags screened", &pb.UpdateSecretRequest{Id: 1, Tags: []string{nul}}, "tags"},
		{"update metadata screened", &pb.UpdateSecretRequest{Id: 1, Metadata: map[string]string{"k": nul}}, "metadata"},
		{"nested message in map value", nested, "fields.struct_value.fields.string_value"},
		{"nested map key", nestedKey, "fields"},
		{"empty message", &pb.CreateSecretRequest{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			_, err := NULInputInterceptor()(authedCtx(), tc.req, &grpc.UnaryServerInfo{FullMethod: secretMethod},
				func(context.Context, any) (any, error) { called = true; return "ok", nil })
			if tc.wantField == "" {
				require.NoError(t, err)
				assert.True(t, called)
				return
			}
			assert.False(t, called, "the handler must not run")
			st, ok := status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, codes.InvalidArgument, st.Code())
			assert.Contains(t, st.Message(), "field "+tc.wantField)
			assert.NotContains(t, st.Message(), nulMarker, "the answer names the field, never the content")
		})
	}
}

// TestNULInput_UnauthenticatedStaysUnauthenticated: behind AuthInterceptor, a request
// with a bad token and a NUL gets Unauthenticated (the screen leaks nothing); the same
// request with a live token gets InvalidArgument.
func TestNULInput_UnauthenticatedStaysUnauthenticated(t *testing.T) {
	h := setupAuthHelper(t)
	defer h.Cleanup()
	mintSessionForTest(t, h, 9101, "nul-alice", "nul-live-token", time.Now().Add(time.Hour))

	req := &pb.CreateSecretRequest{Name: "a\x00b"}
	info := &grpc.UnaryServerInfo{FullMethod: "/keyorix.v1.SecretService/CreateSecret"}
	chain := func(ctx context.Context, called *bool) error {
		_, err := AuthInterceptor(h.CoreService, false)(ctx, req, info, func(ctx context.Context, r any) (any, error) {
			return NULInputInterceptor()(ctx, r, info, func(context.Context, any) (any, error) { *called = true; return "ok", nil })
		})
		return err
	}

	var called bool
	err := chain(bearerCtx("not-a-token"), &called)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	assert.False(t, called)

	err = chain(context.Background(), &called)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	assert.False(t, called)

	err = chain(bearerCtx("nul-live-token"), &called)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.False(t, called)
}

// TestNULInput_PublicMethodNotScreened: a request with no authenticated principal (the
// public health probes) is passed on; REST leaves probes outside /api/v1 unscreened too.
func TestNULInput_PublicMethodNotScreened(t *testing.T) {
	called := false
	_, err := NULInputInterceptor()(context.Background(), &pb.CreateSecretRequest{Name: "a\x00"},
		&grpc.UnaryServerInfo{FullMethod: "/keyorix.v1.SystemService/HealthCheck"},
		func(context.Context, any) (any, error) { called = true; return "ok", nil })
	require.NoError(t, err)
	assert.True(t, called)
}

type recvStream struct {
	grpc.ServerStream
	ctx  context.Context
	msgs []proto.Message
}

func (s *recvStream) Context() context.Context { return s.ctx }

func (s *recvStream) RecvMsg(m any) error {
	if len(s.msgs) == 0 {
		return io.EOF
	}
	proto.Reset(m.(proto.Message))
	proto.Merge(m.(proto.Message), s.msgs[0])
	s.msgs = s.msgs[1:]
	return nil
}

// TestStreamNULInput_EveryReceivedMessageScreened: the third message of a stream is
// refused like the first; a clean stream is untouched.
func TestStreamNULInput_EveryReceivedMessageScreened(t *testing.T) {
	run := func(msgs ...proto.Message) (recvErrs []error) {
		st := &recvStream{ctx: authedCtx(), msgs: msgs}
		_ = StreamNULInputInterceptor()(nil, st, &grpc.StreamServerInfo{FullMethod: "/keyorix.v1.AuditService/StreamAuditLogs"},
			func(_ any, ss grpc.ServerStream) error {
				for {
					var m pb.StreamAuditLogsRequest
					err := ss.RecvMsg(&m)
					if err == io.EOF {
						return nil
					}
					recvErrs = append(recvErrs, err)
					if err != nil {
						return err
					}
				}
			})
		return recvErrs
	}

	clean := &pb.StreamAuditLogsRequest{EventType: proto.String("login")}
	dirty := &pb.StreamAuditLogsRequest{EventType: proto.String(nulMarker + "\x00")}

	errs := run(clean, clean)
	require.Len(t, errs, 2)
	assert.NoError(t, errs[0])
	assert.NoError(t, errs[1])

	errs = run(clean, clean, dirty)
	require.Len(t, errs, 3)
	assert.NoError(t, errs[1])
	assert.Equal(t, codes.InvalidArgument, status.Code(errs[2]))
	assert.Contains(t, errs[2].Error(), "field event_type")
	assert.NotContains(t, errs[2].Error(), nulMarker)
}

// nulReviewedStringFields is the review record for the messages in nulExemptFields:
// EVERY string field (plain, repeated, or map) of each exempt message and its
// disposition. A string field added to an exempt message fails
// TestNULExemptMessagesStringFieldsAreReviewed until someone lists it here and decides
// whether it is a secret value payload ("exempt", then it is also in nulExemptFields) or
// screened.
var nulReviewedStringFields = map[protoreflect.FullName]map[protoreflect.Name]string{
	"keyorix.v1.CreateSecretRequest": {
		"name": "screened", "value": "exempt", "type": "screened", "metadata": "screened", "tags": "screened",
	},
	"keyorix.v1.UpdateSecretRequest": {
		"value": "exempt", "metadata": "screened", "tags": "screened",
	},
}

func TestNULExemptMessagesStringFieldsAreReviewed(t *testing.T) {
	require.Equal(t, len(nulReviewedStringFields), len(nulExemptFields), "reviewed record and exemption table name the same messages")
	for msgName, exempt := range nulExemptFields {
		mt, err := protoregistry.GlobalTypes.FindMessageByName(msgName)
		require.NoError(t, err, "exempt message %s must exist", msgName)

		var have []string
		fields := mt.Descriptor().Fields()
		for i := range fields.Len() {
			fd := fields.Get(i)
			if fd.Kind() == protoreflect.StringKind || (fd.IsMap() && (fd.MapKey().Kind() == protoreflect.StringKind || fd.MapValue().Kind() == protoreflect.StringKind)) {
				have = append(have, string(fd.Name()))
			}
		}
		var reviewed []string
		for name := range nulReviewedStringFields[msgName] {
			reviewed = append(reviewed, string(name))
		}
		sort.Strings(have)
		sort.Strings(reviewed)
		assert.Equal(t, reviewed, have, "%s: a string field was added or removed without review (see nulReviewedStringFields)", msgName)

		for name, reason := range exempt {
			assert.Equal(t, "exempt", nulReviewedStringFields[msgName][name], "%s.%s is exempt but not reviewed as exempt", msgName, name)
			assert.NotEmpty(t, reason)
			fd := fields.ByName(name)
			require.NotNil(t, fd, "%s.%s must exist", msgName, name)
			assert.Equal(t, protoreflect.StringKind, fd.Kind())
		}
		for name, disposition := range nulReviewedStringFields[msgName] {
			_, isExempt := exempt[name]
			assert.Equal(t, disposition == "exempt", isExempt, "%s.%s reviewed as %s", msgName, name, disposition)
		}
	}
}
