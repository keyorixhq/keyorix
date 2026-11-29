package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// secret_audit_unavailable_503_test.go — REVFIX-4803-1 (M2): a secret mutation whose
// in-transaction audit row cannot be written (core.ErrSecretMutationAuditUnavailable)
// answers the same retryable 503 audit_unavailable as every other audited mutation,
// not a 500, and commits nothing. Red before the fix: the secret sentinel did not
// unwrap to core.ErrMutationAuditUnavailable, so answerCoreError and the copy handler
// fell through to 500.

// requireAuditUnavailable503 asserts w is the 503 audit_unavailable answer without the
// storage driver text.
func requireAuditUnavailable503(t *testing.T, w *httptest.ResponseRecorder, what string) {
	t.Helper()
	require.Equal(t, http.StatusServiceUnavailable, w.Code, "%s: %s", what, w.Body.String())
	assert.NotEmpty(t, w.Header().Get("Retry-After"), what)
	assert.Contains(t, w.Body.String(), auditUnavailableCode, what)
	assert.NotContains(t, w.Body.String(), assert.AnError.Error(), "%s: the driver cause must not reach the client", what)
}

func (fw *foldWorld) secretNodes(t *testing.T) int64 {
	t.Helper()
	var n int64
	require.NoError(t, fw.db.Model(&models.SecretNode{}).Count(&n).Error)
	return n
}

// auditRefusingCore is a core over fw's database whose in-transaction audit append
// (LogAuditEventWithAccessLog) refuses the event type stored in refused ("" = none).
// Refusing by event type, not by call count, keeps the fault on the mutation's own
// row: a copy first writes a separate, fail-closed secret.read row for its source.
func (fw *foldWorld) auditRefusingCore(refused *atomic.Value) *core.KeyorixCore {
	refused.Store("")
	return core.NewKeyorixCore(storagetest.Hooked(fw.local, &storagetest.StoreHooks{
		WrapTx: true,
		LogAuditEventWithAccessLog: func(next corestorage.Storage, ctx context.Context, e *models.AuditEvent, al *models.SecretAccessLog) error {
			if e.EventType == refused.Load().(string) {
				return assert.AnError
			}
			return next.LogAuditEventWithAccessLog(ctx, e, al)
		},
	}))
}

func TestSecretMutationAuditOutage_Is503AuditUnavailable(t *testing.T) {
	fw := newFoldWorld(t)
	p, _ := fw.secret(t, "revfix4803")
	var env models.Environment
	require.NoError(t, fw.db.First(&env, "project_id = ?", p.ID).Error)
	// A copy reads the source's current version, so the source has a value.
	src, err := fw.cs.CreateSecret(t.Context(), &core.CreateSecretRequest{
		Name: "revfix4803-src", Value: []byte("val"), ProjectID: p.ID, EnvironmentID: env.ID,
		Type: "generic", CreatedBy: fw.admin.Username, OwnerID: fw.admin.ID,
	})
	require.NoError(t, err)
	var refused atomic.Value
	cs := fw.auditRefusingCore(&refused)

	t.Run("create folder", func(t *testing.T) {
		h := NewFolderHandler(cs)
		call := func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.CreateFolder(w, suReq(http.MethodPost, `{"name":"audited-folder","project_id":`+suID(p.ID)+`,"environment_id":`+suID(env.ID)+`}`, nil))
			return w
		}
		before := fw.secretNodes(t)
		refused.Store("folder.created")
		requireAuditUnavailable503(t, call(), "POST /folders")
		refused.Store("")
		assert.Equal(t, before, fw.secretNodes(t), "a refused folder create commits no row")
		w := call()
		require.Less(t, w.Code, 300, "without the fault the same create succeeds: %s", w.Body.String())
	})

	t.Run("copy secret", func(t *testing.T) {
		h, err := NewSecretHandler(cs)
		require.NoError(t, err)
		dst := &models.Environment{ProjectID: p.ID, Name: "revfix4803-dst"}
		require.NoError(t, fw.db.Create(dst).Error)
		call := func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.CopySecret(w, suReq(http.MethodPost, `{"environment_id":`+suID(dst.ID)+`}`, map[string]string{"id": suID(src.ID)}))
			return w
		}
		before := fw.secretNodes(t)
		refused.Store("secret.created")
		requireAuditUnavailable503(t, call(), "POST /secrets/{id}/copy")
		refused.Store("")
		assert.Equal(t, before, fw.secretNodes(t), "a refused copy commits no secret")
		w := call()
		require.Less(t, w.Code, 300, "without the fault the same copy succeeds: %s", w.Body.String())
	})
}
