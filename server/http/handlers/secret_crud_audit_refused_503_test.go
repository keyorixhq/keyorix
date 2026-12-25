package handlers

// secret_crud_audit_refused_503_test.go — AUDIT-REFUSED-503-1: the four secret
// operations a client uses most (create, update, delete, value read) answer a
// refused audit row with 503, Retry-After and error code audit_unavailable, and
// store nothing / return no value. v0.97.0 answered 500 here: its
// ErrSecretMutationAuditUnavailable did not unwrap to ErrMutationAuditUnavailable
// (fixed on main by 36382eb61, which covered only folder create and copy with a
// handler test). The gRPC twin is
// server/grpc/services/secret_crud_audit_refused_unavailable_test.go.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestSecretCRUD_AuditRowRefused_Is503AuditUnavailable(t *testing.T) {
	fw := newFoldWorld(t)
	p, _ := fw.secret(t, "ar503")
	var env models.Environment
	require.NoError(t, fw.db.First(&env, "project_id = ?", p.ID).Error)
	const oldValue, newValue = "ar503-old-value", "ar503-new-value-never-stored"
	seed := func(name string) uint {
		s, err := fw.cs.CreateSecret(t.Context(), &core.CreateSecretRequest{
			Name: name, Value: []byte(oldValue), ProjectID: p.ID, EnvironmentID: env.ID,
			Type: "generic", CreatedBy: fw.admin.Username, OwnerID: fw.admin.ID,
		})
		require.NoError(t, err)
		return s.ID
	}
	updID, delID, readID := seed("ar503-upd"), seed("ar503-del"), seed("ar503-read")

	// refused holds the event types whose in-transaction row is refused (nil = none).
	var refused atomic.Value
	refused.Store(map[string]bool(nil))
	cs := core.NewKeyorixCore(storagetest.Hooked(fw.local, &storagetest.StoreHooks{
		WrapTx: true,
		LogAuditEventWithAccessLog: func(next corestorage.Storage, ctx context.Context, e *models.AuditEvent, al *models.SecretAccessLog) error {
			if refused.Load().(map[string]bool)[e.EventType] {
				return assert.AnError
			}
			return next.LogAuditEventWithAccessLog(ctx, e, al)
		},
	}))
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)

	versions := func(id uint) int64 {
		var n int64
		require.NoError(t, fw.db.Model(&models.SecretVersion{}).Where("secret_node_id = ?", id).Count(&n).Error)
		return n
	}
	idStr := func(id uint) string { return strconv.FormatUint(uint64(id), 10) }

	cases := []struct {
		name   string
		events []string
		call   func() *httptest.ResponseRecorder
		// unchanged asserts the refused request stored nothing; snapshot runs before it.
		snapshot  func() any
		unchanged func(t *testing.T, before any)
	}{
		{
			name:   "POST /secrets",
			events: []string{"secret.created"},
			call: func() *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				body := `{"name":"ar503-new","value":"` + newValue + `","project_id":` + suID(p.ID) + `,"environment_id":` + suID(env.ID) + `,"type":"generic"}`
				h.CreateSecret(w, userReq(http.MethodPost, "/api/v1/secrets", []byte(body)))
				return w
			},
			snapshot: func() any { return nil },
			unchanged: func(t *testing.T, _ any) {
				var n int64
				require.NoError(t, fw.db.Unscoped().Model(&models.SecretNode{}).Where("name = ?", "ar503-new").Count(&n).Error)
				assert.Zero(t, n, "a refused create commits no secret")
			},
		},
		{
			name:   "PUT /secrets/{id}",
			events: []string{"secret.updated", "secret.rotated"},
			call: func() *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				h.UpdateSecret(w, withIDParam(userReq(http.MethodPut, "/api/v1/secrets/"+idStr(updID), []byte(`{"value":"`+newValue+`"}`)), updID))
				return w
			},
			snapshot: func() any { return versions(updID) },
			unchanged: func(t *testing.T, before any) {
				assert.Equal(t, before, versions(updID), "a refused update commits no new version")
				v, err := fw.cs.GetSecretValue(t.Context(), updID)
				require.NoError(t, err)
				assert.Equal(t, oldValue, string(v), "a refused update keeps the old value")
			},
		},
		{
			name:   "DELETE /secrets/{id}",
			events: []string{"secret.deleted"},
			call: func() *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				h.DeleteSecret(w, withIDParam(userReq(http.MethodDelete, "/api/v1/secrets/"+idStr(delID), nil), delID))
				return w
			},
			snapshot: func() any { return nil },
			unchanged: func(t *testing.T, _ any) {
				var node models.SecretNode
				require.NoError(t, fw.db.First(&node, delID).Error, "a refused delete leaves the secret in place")
			},
		},
		{
			name:   "GET /secrets/{id}?include_value=true",
			events: []string{"secret.read"},
			call: func() *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				h.GetSecret(w, withIDParam(userReq(http.MethodGet, "/api/v1/secrets/"+idStr(readID)+"?include_value=true", nil), readID))
				return w
			},
			snapshot:  func() any { return nil },
			unchanged: func(*testing.T, any) {}, // the body check below covers "value not returned"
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
			w := tc.call()
			refused.Store(map[string]bool(nil))

			require.Equal(t, http.StatusServiceUnavailable, w.Code, "%s: %s", tc.name, w.Body.String())
			assert.NotEmpty(t, w.Header().Get("Retry-After"))
			var body struct {
				Error string `json:"error"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
			assert.Equal(t, auditUnavailableCode, body.Error)
			assert.NotContains(t, w.Body.String(), assert.AnError.Error(), "the driver cause must not reach the client")
			assert.NotContains(t, w.Body.String(), oldValue, "no secret value in a refused answer")
			assert.NotContains(t, w.Body.String(), newValue, "no secret value in a refused answer")
			tc.unchanged(t, before)

			ok := tc.call()
			require.Less(t, ok.Code, 300, "without the fault the same request succeeds: %s", ok.Body.String())
		})
	}
}
