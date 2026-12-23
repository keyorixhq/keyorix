package interceptors

// #5786 at the gRPC edge: a session row with no expires_at is refused
// Unauthenticated by AuthInterceptor, the same answer REST gives (401), over real
// SQLite storage. Control: the same user's session with an expiry reaches the handler.

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestAuthInterceptor_SessionWithNullExpiry_IsUnauthenticated(t *testing.T) {
	_ = i18n.InitializeForTesting()
	db := sqlitetest.Open(t, "oc1null_")
	fuzzworld.Bootstrap(t, db)
	if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	ls := store.NewLocalStorage(db)
	c := core.NewKeyorixCore(ls)
	ctx := context.Background()
	c.SetBootstrapToken("oc1-bootstrap-token")
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: "oc1admin", Email: "oc1admin@example.com", Password: edgePrincipalPW, Token: "oc1-bootstrap-token",
	}); err != nil {
		t.Logf("bootstrap: %v (may already be initialised)", err)
	}
	admin, err := ls.GetUserByUsername(ctx, "oc1admin")
	if err != nil || admin == nil {
		t.Fatalf("admin lookup: %v", err)
	}

	prevLimiter := globalGRPCTokenAuthFailureLimiter
	globalGRPCTokenAuthFailureLimiter = &grpcIPFailureLimiter{limiters: map[string]*grpcPrincipalBucket{}}
	t.Cleanup(func() { globalGRPCTokenAuthFailureLimiter = prevLimiter })

	exp := time.Now().Add(24 * time.Hour)
	const liveTok, nullTok = "oc1-session-live-token", "oc1-session-null-expiry-token"
	if _, err := ls.CreateSession(ctx, &models.Session{UserID: admin.ID, SessionToken: liveTok, ExpiresAt: &exp}); err != nil {
		t.Fatalf("seed live session: %v", err)
	}
	nullSess, err := ls.CreateSession(ctx, &models.Session{UserID: admin.ID, SessionToken: nullTok, ExpiresAt: &exp})
	if err != nil {
		t.Fatalf("seed session: %v", err)
	}
	// Through Save so Session.BeforeSave runs; it leaves a nil ExpiresAt NULL.
	var row models.Session
	if err := db.First(&row, nullSess.ID).Error; err != nil {
		t.Fatalf("read session: %v", err)
	}
	row.ExpiresAt = nil
	if err := db.Save(&row).Error; err != nil {
		t.Fatalf("null expires_at: %v", err)
	}

	ic := AuthInterceptor(c, false)
	info := &grpc.UnaryServerInfo{FullMethod: "/keyorix.v1.SecretService/GetSecret"}
	call := func(tok string) (bool, error) {
		reached := false
		md := metadata.Pairs("authorization", "Bearer "+tok)
		_, err := ic(metadata.NewIncomingContext(ctx, md), nil, info, func(context.Context, any) (any, error) {
			reached = true
			return "ok", nil
		})
		return reached, err
	}

	if reached, err := call(liveTok); err != nil || !reached {
		t.Fatalf("control: a session with an expiry must reach the handler, reached=%v err=%v", reached, err)
	}
	reached, err := call(nullTok)
	if reached {
		t.Fatal("a session row with no expires_at reached the handler")
	}
	if got := status.Code(err); got != codes.Unauthenticated {
		t.Fatalf("want Unauthenticated (REST answers 401), got %v: %v", got, err)
	}
}
