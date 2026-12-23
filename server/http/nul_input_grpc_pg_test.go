package http

// nul_input_grpc_pg_test.go — the gRPC half of nul_input_pg_test.go: a NUL in a string
// field of an authenticated gRPC request answers InvalidArgument over PostgreSQL, the
// backend that rejects the byte (SQLSTATE 22021, which answered Internal before
// NULInputInterceptor). Skips without KEYORIX_TEST_PG_DSN. INV-GRPC-nul-input-refused-before-handler.

import (
	"context"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	keyorixgrpc "github.com/keyorixhq/keyorix/server/grpc"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestNULInput_GRPCPostgresAnswersInvalidArgument(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	t.Cleanup(i18n.ResetForTesting)
	db := fuzzworld.OpenPostgres(t, "nulgrpc")
	if db == nil {
		t.Skip("KEYORIX_TEST_PG_DSN not set")
	}
	fuzzworld.Bootstrap(t, db)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetBootstrapToken("nul-grpc-bootstrap-token")
	ctx := context.Background()
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{Username: "nulgrpcadmin", Email: "nulgrpcadmin@example.com", Password: "TestPassword123!", Token: "nul-grpc-bootstrap-token"}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	session, _, err := c.Login(ctx, &core.LoginRequest{Username: "nulgrpcadmin", Password: "TestPassword123!"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	proj, err := c.CreateProject(ctx, "nul-grpc-proj", "")
	if err != nil {
		t.Fatalf("project: %v", err)
	}

	srv, err := keyorixgrpc.NewServer(&config.Config{}, c)
	if err != nil {
		t.Fatalf("grpc server: %v", err)
	}
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	secrets := pb.NewSecretServiceClient(conn)
	audit := pb.NewAuditServiceClient(conn)

	authed := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+session.SessionToken))
	const marker = "CONTENT-MUST-NOT-ECHO"
	nul := marker + "\x00"

	// Every request below is valid but for the NUL, so on the base commit it reaches
	// PostgreSQL (Internal, SQLSTATE 22021) instead of failing earlier on validation.
	env, err := c.CreateEnvironment(ctx, proj.ID, "nul-grpc-env")
	if err != nil {
		t.Fatalf("environment: %v", err)
	}
	valid := func() *pb.CreateSecretRequest {
		return &pb.CreateSecretRequest{Name: "ok", Value: "v", ProjectId: uint32(proj.ID), EnvironmentId: uint32(env.ID), Type: "password"}
	}
	existing, err := secrets.CreateSecret(authed, func() *pb.CreateSecretRequest { r := valid(); r.Name = "existing"; return r }())
	if err != nil {
		t.Fatalf("create the secret to update: %v", err)
	}

	refused := func(t *testing.T, err error, field string) {
		t.Helper()
		st, _ := status.FromError(err)
		if st.Code() != codes.InvalidArgument || !strings.Contains(st.Message(), "field "+field) {
			t.Fatalf("got %v, want InvalidArgument naming field %q", err, field)
		}
		if strings.Contains(st.Message(), marker) {
			t.Fatalf("the answer echoes the input: %q", st.Message())
		}
	}

	t.Run("unary string field", func(t *testing.T) {
		r := valid()
		r.Name = nul
		_, err := secrets.CreateSecret(authed, r)
		refused(t, err, "name")
	})
	t.Run("map key", func(t *testing.T) {
		r := valid()
		r.Metadata = map[string]string{nul: "v"}
		_, err := secrets.CreateSecret(authed, r)
		refused(t, err, "metadata")
	})
	t.Run("repeated field", func(t *testing.T) {
		_, err := secrets.UpdateSecret(authed, &pb.UpdateSecretRequest{Id: existing.Id, Tags: []string{"a", nul}})
		refused(t, err, "tags")
	})
	t.Run("secret value payload is not screened", func(t *testing.T) {
		r := valid()
		r.Name = "nul-in-value"
		r.Value = nul
		_, err := secrets.CreateSecret(authed, r)
		if st, _ := status.FromError(err); strings.Contains(st.Message(), "NUL character") {
			t.Fatalf("a NUL in the secret value was refused as input: %v", err)
		}
	})
	t.Run("unauthenticated stays Unauthenticated", func(t *testing.T) {
		_, err := secrets.CreateSecret(ctx, &pb.CreateSecretRequest{Name: nul, Value: "v"})
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("no credentials: got %v, want Unauthenticated", err)
		}
		bad := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer not-a-token"))
		_, err = secrets.CreateSecret(bad, &pb.CreateSecretRequest{Name: nul, Value: "v"})
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("bad token: got %v, want Unauthenticated", err)
		}
	})
	t.Run("stream request message", func(t *testing.T) {
		stream, err := audit.StreamAuditLogs(authed, &pb.StreamAuditLogsRequest{EventType: proto.String(nul)})
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		_, err = stream.Recv()
		refused(t, err, "event_type")
	})
}
