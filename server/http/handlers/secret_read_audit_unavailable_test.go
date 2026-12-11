package handlers

// secret_read_audit_unavailable_test.go — FIX-AUDIT-OUTAGE-CONNECT-READ-1 (G10 of the
// ADR-112 audit sweep): a secret value read whose secret.read row cannot be written
// withholds the value, as before, and now answers like every other audit refusal: 503,
// Retry-After, code audit_unavailable, the read's own sentence. Red before the fix: both
// value routes answered 500 InternalError "Failed to record audit trail", and template
// render 500 "Failed to render template".

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/middleware"
)

const g10SecretValue = "g10-value-never-disclosed"

func TestSecretValueRead_AuditRowRefused_Is503AuditUnavailable(t *testing.T) {
	fw := newFoldWorld(t)
	p, _ := fw.secret(t, "g10read")
	var env models.Environment
	require.NoError(t, fw.db.First(&env, "project_id = ?", p.ID).Error)
	created, err := fw.cs.CreateSecret(t.Context(), &core.CreateSecretRequest{
		Name: "g10read-value", Value: []byte(g10SecretValue), ProjectID: p.ID, EnvironmentID: env.ID,
		Type: "generic", CreatedBy: fw.admin.Username, OwnerID: fw.admin.ID,
	})
	require.NoError(t, err)
	var node models.SecretNode
	require.NoError(t, fw.db.First(&node, created.ID).Error)

	var refused atomic.Value
	h, err := NewSecretHandler(fw.auditRefusingCore(&refused))
	require.NoError(t, err)

	routes := map[string]func() *httptest.ResponseRecorder{
		"GET /secrets/{id}?include_value=true": func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			url := "/api/v1/secrets/" + strconv.FormatUint(uint64(created.ID), 10) + "?include_value=true"
			h.GetSecret(w, withIDParam(userReq(http.MethodGet, url, nil), created.ID))
			return w
		},
		"GET /secrets/value?ref=": func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			r := userReq(http.MethodGet, "/api/v1/secrets/value?ref=x", nil)
			h.GetSecretValueByRef(w, r.WithContext(middleware.WithResolvedSecretRef(r.Context(), &node)))
			return w
		},
		// Render reads the referenced value through the same secret.read row.
		"POST /projects/{id}/secrets/render": func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			body := []byte(`{"template":"${secret:` + env.Name + `/g10read-value}"}`)
			r := userReq(http.MethodPost, "/api/v1/projects/x/secrets/render", body)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", strconv.FormatUint(uint64(p.ID), 10))
			h.RenderTemplate(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx)))
			return w
		},
	}
	for name, call := range routes {
		t.Run(name, func(t *testing.T) {
			refused.Store("secret.read")
			w := call()
			requireAuditUnavailable503(t, w, name)
			assert.Contains(t, w.Body.String(), "the value was not returned", "the read's own sentence, not \"nothing was changed\"")
			assert.NotContains(t, w.Body.String(), g10SecretValue, "a refused row must never let the value out")
			assert.NotContains(t, w.Body.String(), `"value"`)

			refused.Store("")
			w = call()
			require.Equal(t, http.StatusOK, w.Code, "without the fault the same read succeeds: %s", w.Body.String())
			assert.Contains(t, w.Body.String(), g10SecretValue)
		})
	}
}
