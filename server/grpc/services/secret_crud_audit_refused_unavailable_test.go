package services

// secret_crud_audit_refused_unavailable_test.go — AUDIT-REFUSED-503-1, gRPC twin of
// server/http/handlers/secret_crud_audit_refused_503_test.go: CreateSecret,
// UpdateSecret, DeleteSecret and GetSecretValue whose audit row is refused answer
// codes.Unavailable with reason audit_unavailable, store nothing and return no value.
// v0.97.0 answered Internal for the three mutations: its
// ErrSecretMutationAuditUnavailable did not unwrap to ErrMutationAuditUnavailable.

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestSecretService_CRUD_AuditRowRefusedIsUnavailable(t *testing.T) {
	r := newSecretTestRig(t)
	ctx := authCtx(1, "owner", "secrets.write", "secrets.read", "secrets.delete")
	const oldValue, newValue = "ar503-grpc-old", "ar503-grpc-new-never-stored"
	upd := r.createSecret(t, ctx, "ar503-grpc-upd", oldValue)
	del := r.createSecret(t, ctx, "ar503-grpc-del", oldValue)
	read := r.createSecret(t, ctx, "ar503-grpc-read", oldValue)

	var refused atomic.Value
	refused.Store(map[string]bool(nil))
	svc := NewSecretService(core.NewKeyorixCore(storagetest.Hooked(store.NewLocalStorage(r.db), &storagetest.StoreHooks{
		WrapTx: true,
		LogAuditEventWithAccessLog: func(next storage.Storage, c context.Context, e *models.AuditEvent, al *models.SecretAccessLog) error {
			if refused.Load().(map[string]bool)[e.EventType] {
				return assert.AnError
			}
			return next.LogAuditEventWithAccessLog(c, e, al)
		},
	})))

	versions := func(id uint32) int64 {
		var n int64
		require.NoError(t, r.db.Model(&models.SecretVersion{}).Where("secret_node_id = ?", id).Count(&n).Error)
		return n
	}

	cases := []struct {
		name      string
		events    []string
		call      func() (returned bool, err error)
		snapshot  func() any
		unchanged func(t *testing.T, before any)
	}{
		{
			name:   "CreateSecret",
			events: []string{"secret.created"},
			call: func() (bool, error) {
				resp, err := svc.CreateSecret(ctx, &pb.CreateSecretRequest{
					Name: "ar503-grpc-new", Value: newValue, ProjectId: 1, EnvironmentId: 1, Type: "password",
				})
				return resp != nil, err
			},
			snapshot: func() any { return nil },
			unchanged: func(t *testing.T, _ any) {
				var n int64
				require.NoError(t, r.db.Unscoped().Model(&models.SecretNode{}).Where("name = ?", "ar503-grpc-new").Count(&n).Error)
				assert.Zero(t, n, "a refused create commits no secret")
			},
		},
		{
			name:   "UpdateSecret",
			events: []string{"secret.updated", "secret.rotated"},
			call: func() (bool, error) {
				v := newValue
				resp, err := svc.UpdateSecret(ctx, &pb.UpdateSecretRequest{Id: upd.GetId(), Value: &v})
				return resp != nil, err
			},
			snapshot: func() any { return versions(upd.GetId()) },
			unchanged: func(t *testing.T, before any) {
				assert.Equal(t, before, versions(upd.GetId()), "a refused update commits no new version")
				v, err := r.core.GetSecretValue(t.Context(), uint(upd.GetId()))
				require.NoError(t, err)
				assert.Equal(t, oldValue, string(v), "a refused update keeps the old value")
			},
		},
		{
			name:   "DeleteSecret",
			events: []string{"secret.deleted"},
			call: func() (bool, error) {
				resp, err := svc.DeleteSecret(ctx, &pb.DeleteSecretRequest{Id: del.GetId()})
				return resp != nil, err
			},
			snapshot: func() any { return nil },
			unchanged: func(t *testing.T, _ any) {
				var node models.SecretNode
				require.NoError(t, r.db.First(&node, del.GetId()).Error, "a refused delete leaves the secret in place")
			},
		},
		{
			name:   "GetSecretValue",
			events: []string{"secret.read"},
			call: func() (bool, error) {
				resp, err := svc.GetSecretValue(ctx, &pb.GetSecretRequest{Id: read.GetId()})
				return resp != nil, err
			},
			snapshot:  func() any { return nil },
			unchanged: func(*testing.T, any) {}, // the nil-response check below covers "value not returned"
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set := map[string]bool{}
			for _, e := range tc.events {
				set[e] = true
			}
			before := tc.snapshot()
			refused.Store(set)
			returned, err := tc.call()
			refused.Store(map[string]bool(nil))

			require.Error(t, err)
			assert.False(t, returned, "a refused call returns no payload")
			st, _ := status.FromError(err)
			require.Equal(t, codes.Unavailable, st.Code(), "an audit outage is retryable, not %s: %v", st.Code(), err)
			assert.NotContains(t, st.Message(), assert.AnError.Error(), "the driver cause must not reach the client")
			assert.NotContains(t, st.Message(), oldValue)
			assert.NotContains(t, st.Message(), newValue)
			var reason string
			for _, d := range st.Details() {
				if info, ok := d.(*errdetails.ErrorInfo); ok {
					reason = info.GetReason()
				}
			}
			assert.Equal(t, "audit_unavailable", reason)
			tc.unchanged(t, before)

			_, err = tc.call()
			require.NoError(t, err, "without the fault the same call succeeds")
		})
	}
}
