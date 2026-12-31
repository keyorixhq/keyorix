package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/logsink"
	"github.com/keyorixhq/keyorix/server/grpc/interceptors"
	"github.com/keyorixhq/keyorix/server/http/handlers"
	"github.com/keyorixhq/keyorix/server/middleware"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// ADR-134 D7 on gRPC: GetAuditLogs and StreamAuditLogs carry the same audit
// integrity notice as REST GET /api/v1/audit/logs once the seal row holds a
// segment restart record, and fail closed when it cannot be read.

const grpcNoticeKid = "v1"

const grpcClosedSegmentSentence = "Events #1–#1041 belong to closed segment 1, BROKEN at #18"

// seedGRPCRestartRecord signs one v3 restart record closing segment 1 (events
// #1–#1041, first break #18) under a test checkpoint key and stores it as the
// seal row, the way server/http/handlers' restartedChainFixture does (this
// release cannot write one: the restart only plans).
func seedGRPCRestartRecord(t *testing.T, svc *AuditGRPCService, db *gorm.DB) {
	t.Helper()
	key := bytes.Repeat([]byte{0x7}, 32)
	svc.core.SetAuditCheckpointKey(key, grpcNoticeKid)
	payload, err := json.Marshal(map[string]any{
		"v": 3, "seq": 1, "kind": "restart", "segment": 2, "at": "2026-12-20T10:00:00Z",
		"closed": map[string]any{
			"from": map[string]any{"id": 1}, "tail": map[string]any{"id": 1041},
			"breaks": []map[string]any{{"id": 18, "kind": "hash_mismatch"}}, "break_count": 1,
		},
	})
	require.NoError(t, err)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("auditseal-v1\x00" + grpcNoticeKid + "\x00"))
	m.Write(payload)
	line := strings.Join([]string{"aseal-v1", base64.RawURLEncoding.EncodeToString(payload), grpcNoticeKid, hex.EncodeToString(m.Sum(nil))}, "\x1f")
	require.NoError(t, db.Exec("INSERT INTO system_metadata (key, value) VALUES (?, ?)", "audit_seals", line).Error)
}

func TestAuditService_GetAuditLogs_ClosedSegmentNotice(t *testing.T) {
	svc, db := newAuditServiceDB(t)
	seedGRPCRestartRecord(t, svc, db)

	resp, err := svc.GetAuditLogs(auditCtx(), &pb.GetAuditLogsRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, resp.GetLogs())
	n := resp.GetIntegrityNotice()
	require.NotNil(t, n, "a response that returns audit events after a restart carries the notice")
	assert.Contains(t, n.GetMessage(), grpcClosedSegmentSentence)
	assert.False(t, n.GetUnauthenticated())
	require.Len(t, n.GetSegments(), 1)
	s := n.GetSegments()[0]
	assert.Equal(t, uint32(1), s.GetSegment())
	assert.Equal(t, uint32(1), s.GetRestartSeq())
	assert.Equal(t, uint64(1), s.GetFromId())
	assert.Equal(t, uint64(1041), s.GetThroughId())
	assert.Equal(t, uint64(18), s.GetFirstBrokenId())
	assert.Equal(t, int64(1), s.GetBreakCount())
	assert.Equal(t, time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC), s.GetRestartAt().AsTime())
}

func TestAuditService_GetAuditLogs_NoNoticeOnAChainNeverRestarted(t *testing.T) {
	svc := newAuditService(t)
	resp, err := svc.GetAuditLogs(auditCtx(), &pb.GetAuditLogsRequest{})
	require.NoError(t, err)
	assert.Nil(t, resp.GetIntegrityNotice())
}

// A forged record still gives a notice: it names nothing and says so.
func TestAuditService_GetAuditLogs_UnauthenticatedRecordSaysSo(t *testing.T) {
	svc, db := newAuditServiceDB(t)
	seedGRPCRestartRecord(t, svc, db)
	svc.core.SetAuditCheckpointKey(bytes.Repeat([]byte{0x9}, 32), grpcNoticeKid) // not the key it was signed under

	resp, err := svc.GetAuditLogs(auditCtx(), &pb.GetAuditLogsRequest{})
	require.NoError(t, err)
	n := resp.GetIntegrityNotice()
	require.NotNil(t, n)
	assert.True(t, n.GetUnauthenticated())
	assert.Empty(t, n.GetSegments())
	assert.Contains(t, n.GetMessage(), "cannot be named")
}

// A seal row that cannot be read is an error, never a response without the notice.
func TestAuditService_GetAuditLogs_UnreadableSealRowFailsClosed(t *testing.T) {
	svc, db := newAuditServiceDB(t)
	require.NoError(t, db.Exec("DROP TABLE system_metadata").Error)

	resp, err := svc.GetAuditLogs(auditCtx(), &pb.GetAuditLogsRequest{})
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.NotContains(t, err.Error(), "system_metadata", "the error does not echo the storage detail")
}

// seedStreamBacklog writes two events: the stream resumes after the first
// (after_id 0 would mean "tail from the head") and replays the second.
func seedStreamBacklog(t *testing.T, db *gorm.DB) {
	t.Helper()
	uid := uint(1)
	require.NoError(t, db.Create(&models.AuditEvent{ID: 1, EventType: "secret.created", UserID: &uid, EventTime: time.Now()}).Error)
	require.NoError(t, db.Create(&models.AuditEvent{ID: 2, EventType: "secret.read", UserID: &uid, EventTime: time.Now()}).Error)
}

// runNoticeStream starts StreamAuditLogs on a fake stream after event 1 (the
// backlog replays event 2) and returns the stream once the first event arrived, or the
// stream's error if it ended first.
func runNoticeStream(t *testing.T, svc *AuditGRPCService) (*fakeAuditStream, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(auditCtx())
	t.Cleanup(cancel)
	stream := &fakeAuditStream{ctx: ctx}
	after := uint32(1)
	done := make(chan error, 1)
	go func() { done <- svc.StreamAuditLogs(&pb.StreamAuditLogsRequest{AfterId: &after}, stream) }()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case err := <-done:
			return stream, err
		case <-deadline:
			t.Fatal("stream neither sent an event nor ended")
		default:
		}
		if stream.count() > 0 {
			return stream, nil
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAuditService_StreamAuditLogs_NoticeInHeaderBeforeFirstEvent(t *testing.T) {
	svc, db := newStreamCore(t)
	seedStreamBacklog(t, db)
	seedGRPCRestartRecord(t, svc, db)

	stream, err := runNoticeStream(t, svc)
	require.NoError(t, err)
	hdr, sentBefore := stream.headerState()
	require.True(t, sentBefore, "the header is sent before the first event")
	vals := hdr.Get(AuditIntegrityNoticeHeader)
	require.Len(t, vals, 1, "one notice per stream")
	n := &pb.AuditIntegrityNotice{}
	require.NoError(t, proto.Unmarshal([]byte(vals[0]), n))
	assert.Contains(t, n.GetMessage(), grpcClosedSegmentSentence)
	require.Len(t, n.GetSegments(), 1)
}

func TestAuditService_StreamAuditLogs_NoNoticeHeaderOnAChainNeverRestarted(t *testing.T) {
	svc, db := newStreamCore(t)
	seedStreamBacklog(t, db)

	stream, err := runNoticeStream(t, svc)
	require.NoError(t, err)
	hdr, sentBefore := stream.headerState()
	assert.True(t, sentBefore, "the header is sent at the start, so a client can read it before any event")
	assert.Empty(t, hdr.Get(AuditIntegrityNoticeHeader))
}

func TestAuditService_StreamAuditLogs_UnreadableSealRowFailsToStart(t *testing.T) {
	svc, db := newStreamCore(t)
	seedStreamBacklog(t, db)
	require.NoError(t, db.Exec("DROP TABLE system_metadata").Error)

	stream, err := runNoticeStream(t, svc)
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Zero(t, stream.count(), "no event is sent on a stream that cannot read the notice")
}

// Over a real gRPC transport: the -bin header survives encoding (the notice
// carries a non-ASCII en dash, which a text header would refuse) and arrives
// before the first event.
func TestAuditService_StreamAuditLogs_NoticeHeaderOverTheWire(t *testing.T) {
	svc, db := newStreamCore(t)
	seedStreamBacklog(t, db)
	seedGRPCRestartRecord(t, svc, db)

	user := &interceptors.UserContext{UserID: 1, Username: "admin", Permissions: []string{"audit.read"}}
	srv := grpc.NewServer(
		grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			return h(context.WithValue(ctx, interceptors.GetUserContextKey(), user), req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			return h(srv, &userStream{ServerStream: ss, ctx: context.WithValue(ss.Context(), interceptors.GetUserContextKey(), user)})
		}),
	)
	pb.RegisterAuditServiceServer(srv, svc)
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := pb.NewAuditServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	after := uint32(1)
	st, err := client.StreamAuditLogs(ctx, &pb.StreamAuditLogsRequest{AfterId: &after})
	require.NoError(t, err)
	hdr, err := st.Header()
	require.NoError(t, err)
	vals := hdr.Get(AuditIntegrityNoticeHeader)
	require.Len(t, vals, 1)
	n := &pb.AuditIntegrityNotice{}
	require.NoError(t, proto.Unmarshal([]byte(vals[0]), n))
	assert.Contains(t, n.GetMessage(), grpcClosedSegmentSentence)
	ev, err := st.Recv()
	require.NoError(t, err)
	assert.Equal(t, "secret.read", ev.GetEventType())

	unary, err := client.GetAuditLogs(ctx, &pb.GetAuditLogsRequest{})
	require.NoError(t, err)
	assert.Equal(t, n.GetMessage(), unary.GetIntegrityNotice().GetMessage(), "stream header and unary field carry the same notice")
}

type userStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *userStream) Context() context.Context { return s.ctx }

// REST GET /api/v1/audit/logs and gRPC GetAuditLogs return the same notice for
// the same database: same message, same segments.
func TestAuditIntegrityNotice_RESTAndGRPCSameText(t *testing.T) {
	svc, db := newAuditServiceDB(t)
	seedGRPCRestartRecord(t, svc, db)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil)
	r = r.WithContext(context.WithValue(r.Context(), middleware.GetUserContextKey(), &middleware.UserContext{UserID: 1, Username: "alice"}))
	handlers.NewAuditHandler(svc.core).GetAuditLogs(w, r)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var rest struct {
		Data struct {
			IntegrityNotice struct {
				Message  string `json:"message"`
				Segments []struct {
					Segment       uint32    `json:"segment"`
					RestartSeq    uint32    `json:"restart_seq"`
					RestartAt     time.Time `json:"restart_at"`
					FromID        uint64    `json:"from_id"`
					ThroughID     uint64    `json:"through_id"`
					FirstBrokenID uint64    `json:"first_broken_id"`
					BreakCount    int64     `json:"break_count"`
				} `json:"segments"`
				Unauthenticated bool `json:"unauthenticated"`
			} `json:"integrity_notice"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rest), w.Body.String())

	resp, err := svc.GetAuditLogs(auditCtx(), &pb.GetAuditLogsRequest{})
	require.NoError(t, err)
	g := resp.GetIntegrityNotice()
	require.NotNil(t, g)
	rn := rest.Data.IntegrityNotice
	require.NotEmpty(t, rn.Message)
	assert.Equal(t, rn.Message, g.GetMessage())
	assert.Equal(t, rn.Unauthenticated, g.GetUnauthenticated())
	require.Len(t, g.GetSegments(), len(rn.Segments))
	for i, rs := range rn.Segments {
		gs := g.GetSegments()[i]
		assert.Equal(t, rs.Segment, gs.GetSegment())
		assert.Equal(t, rs.RestartSeq, gs.GetRestartSeq())
		assert.True(t, rs.RestartAt.Equal(gs.GetRestartAt().AsTime()))
		assert.Equal(t, rs.FromID, gs.GetFromId())
		assert.Equal(t, rs.ThroughID, gs.GetThroughId())
		assert.Equal(t, rs.FirstBrokenID, gs.GetFirstBrokenId())
		assert.Equal(t, rs.BreakCount, gs.GetBreakCount())
	}
}

// cancelOnSealRead cancels the caller's context at the moment the notice's seal
// row ("audit_seals") is read and fails that read with the context error, as the
// production driver does: a client that leaves exactly during the notice read.
func cancelOnSealRead(t *testing.T, db *gorm.DB, cancel context.CancelFunc) {
	t.Helper()
	require.NoError(t, db.Callback().Query().After("gorm:query").Register("test:cancel_on_seal_read", func(tx *gorm.DB) {
		if tx.Statement.Table != "system_metadata" {
			return
		}
		for _, v := range tx.Statement.Vars {
			if v == "audit_seals" {
				cancel()
				tx.Error = tx.Statement.Context.Err() // what the driver returns for a cancelled context
			}
		}
	}))
}

// A client that leaves during the notice read gets its own context error, not
// Internal, and the server logs no "failed to read" line for it (the #5848
// pattern the stream's other storage reads follow).
func TestAuditService_GetAuditLogs_CancelDuringNoticeReadIsNotInternal(t *testing.T) {
	svc, db := newAuditServiceDB(t)
	ctx, cancel := context.WithCancel(auditCtx())
	defer cancel()
	cancelOnSealRead(t, db, cancel)
	var buf logsink.Sink
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	resp, err := svc.GetAuditLogs(ctx, &pb.GetAuditLogsRequest{})
	log.SetOutput(prev)
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.ErrorIs(t, err, context.Canceled)
	assert.NotEqual(t, codes.Internal, status.Code(err))
	assert.NotContains(t, buf.String(), "failed to read the audit integrity notice")
}

func TestAuditService_StreamAuditLogs_CancelDuringNoticeReadIsNotInternal(t *testing.T) {
	svc, db := newStreamCore(t)
	ctx, cancel := context.WithCancel(auditCtx())
	defer cancel()
	cancelOnSealRead(t, db, cancel)
	var buf logsink.Sink
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	stream := &fakeAuditStream{ctx: ctx}
	err := svc.StreamAuditLogs(&pb.StreamAuditLogsRequest{}, stream)
	log.SetOutput(prev)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.NotEqual(t, codes.Internal, status.Code(err))
	assert.NotContains(t, buf.String(), "failed to read the audit integrity notice")
	assert.Zero(t, stream.count())
}
