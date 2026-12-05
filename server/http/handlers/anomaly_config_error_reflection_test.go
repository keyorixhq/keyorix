package handlers

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestUpdateAnomalyConfig_StorageErrorNamingTheLimitIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): UpdateAnomalyConfig sent the error text as a 400 whenever
// it contained "exceeds the maximum", so a storage error from the save carrying those
// words was reflected verbatim. Only validateAnomalyConfig's refusal
// (core.ErrValidation) is the 400.
func TestUpdateAnomalyConfig_StorageErrorNamingTheLimitIsNotReflected(t *testing.T) {
	const detail = "driver-detail-a8f0"
	ts, token, fs := newAnomalyConfigTestServer(t, "errtextanomaly")
	fs.Arm(&faultstorage.FaultSpec{Method: "SaveAnomalyConfig", NthCall: 1, Kind: faultstorage.KindError,
		Err: errors.New("pq: value exceeds the maximum column width " + detail)})
	defer fs.Arm(nil)
	req, err := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/admin/anomaly-config", strings.NewReader(`{"lookback_days":30}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	require.True(t, fs.Fired(), "the storage fault must fire: %s", body)
	assert.NotContains(t, string(body), detail, "the storage error's text reached the client")
	assert.NotEqual(t, http.StatusBadRequest, resp.StatusCode, "a storage failure is not a bad request")
}

// TestUpdateAnomalyConfig_LimitRefusalStillReflected: the caller still learns which
// knob is over its ceiling.
func TestUpdateAnomalyConfig_LimitRefusalStillReflected(t *testing.T) {
	ts, token, _ := newAnomalyConfigTestServer(t, "errtextanomalyok")
	req, err := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/admin/anomaly-config", strings.NewReader(`{"lookback_days":100000}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, string(body))
	assert.Contains(t, string(body), "lookback_days exceeds the maximum of")
}
