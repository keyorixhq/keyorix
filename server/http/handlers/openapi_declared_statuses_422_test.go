// openapi_declared_statuses_422_test.go — the 422 answer of the rotation-policy create and
// update handlers, and the statuses of PUT /secret-templates/{id}, are declared in
// openapi.yaml. Same approach as openapi_declared_statuses_test.go: drive the handler,
// then read the declared statuses straight from the spec.
package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

func TestOpenAPIDeclaredStatuses_RotationPolicyInputErrorIs422(t *testing.T) {
	cs := rotationPolicyFixturePR1(t)
	h := NewRotationPolicyHandler(cs)
	policy := mkRotationPolicyPR1(t, cs)

	createBody, _ := json.Marshal(map[string]any{
		"name": "bad\x1bname", "scope": "project", "project_id": 1, "interval_days": 45,
	})
	createReq := withUserCtx(httptest.NewRequest(http.MethodPost, "/api/v1/rotation-policies", bytes.NewReader(createBody)))
	createReq.Header.Set("Content-Type", "application/json")
	cw := httptest.NewRecorder()
	h.Create(cw, createReq)
	require.Equal(t, http.StatusUnprocessableEntity, cw.Code, cw.Body.String())
	assert.True(t, declaredStatuses(t, http.MethodPost, "/api/v1/rotation-policies")[strconv.Itoa(cw.Code)],
		"createRotationPolicy answers %d and must declare it", cw.Code)

	updateBody, _ := json.Marshal(map[string]any{"name": "bad\x1bname", "interval_days": 45})
	updateReq := withUserCtx(withChiParam(
		httptest.NewRequest(http.MethodPut, "/api/v1/rotation-policies/1", bytes.NewReader(updateBody)),
		"id", strconv.FormatUint(uint64(policy.ID), 10),
	))
	updateReq.Header.Set("Content-Type", "application/json")
	uw := httptest.NewRecorder()
	h.Update(uw, updateReq)
	require.Equal(t, http.StatusUnprocessableEntity, uw.Code, uw.Body.String())
	assert.True(t, declaredStatuses(t, http.MethodPut, "/api/v1/rotation-policies/{id}")[strconv.Itoa(uw.Code)],
		"updateRotationPolicy answers %d and must declare it", uw.Code)
}

func TestOpenAPIDeclaredStatuses_UpdateSecretTemplate(t *testing.T) {
	_, cs, _, _, _ := freshSecretFixturePR4(t)
	h := NewSecretTemplateHandler(cs)
	first, err := cs.CreateSecretTemplate(t.Context(), &core.CreateSecretTemplateRequest{Name: "declared-first", CreatedBy: 1})
	require.NoError(t, err)
	_, err = cs.CreateSecretTemplate(t.Context(), &core.CreateSecretTemplateRequest{Name: "declared-second", CreatedBy: 1})
	require.NoError(t, err)

	put := func(id string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := withUserCtx(withChiParam(
			httptest.NewRequest(http.MethodPut, "/api/v1/secret-templates/1", bytes.NewReader(raw)),
			"id", id,
		))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.Update(w, req)
		return w
	}
	firstID := strconv.FormatUint(uint64(first.ID), 10)
	declared := declaredStatuses(t, http.MethodPut, "/api/v1/secret-templates/{id}")

	for want, w := range map[int]*httptest.ResponseRecorder{
		http.StatusOK:         put(firstID, map[string]any{"name": "declared-renamed"}),
		http.StatusBadRequest: put(firstID, map[string]any{"name": ""}),
		http.StatusNotFound:   put("9999", map[string]any{"name": "declared-missing"}),
		http.StatusConflict:   put(firstID, map[string]any{"name": "declared-second"}),
	} {
		require.Equal(t, want, w.Code, w.Body.String())
		assert.True(t, declared[strconv.Itoa(want)], "updateSecretTemplate answers %d and must declare it", want)
	}
}
