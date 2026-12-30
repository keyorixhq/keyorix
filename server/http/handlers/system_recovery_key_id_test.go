package handlers

// system_recovery_key_id_test.go: ADR-108 Amendment 1 T6. /system/info shows
// the recovery key id to a global admin, next to the generation, with the same
// visibility as before (a caller without system.write sees no recovery_key);
// the response never carries the key or the whole verifier.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func systemInfoBody(t *testing.T, cs *core.KeyorixCore) string {
	t.Helper()
	rr := httptest.NewRecorder()
	MakeSystemInfoHandler(&config.Config{}, cs)(rr, userCtxForTest(httptest.NewRequest(http.MethodGet, "/api/v1/system/info", nil)))
	require.Equal(t, http.StatusOK, rr.Code)
	return rr.Body.String()
}

func seedSystemInfoRecoveryKey(t *testing.T, cs *core.KeyorixCore) (key []byte, verifier string) {
	t.Helper()
	key, err := recoverykey.GenerateSymbols()
	require.NoError(t, err)
	verifier = recoverykey.HashNormalized(key)
	require.NoError(t, cs.StorageForTesting().SetRecoveryKeyRecord(context.Background(),
		&models.RecoveryKeyRecord{KeyHash: verifier, KeyVersion: 4}))
	return key, verifier
}

// Red on main: recovery_key has no key_id.
func TestMakeSystemInfoHandler_RecoveryKeyID_AdminOnly(t *testing.T) {
	t.Run("admin", func(t *testing.T) {
		cs, _ := freshCoreS12WithAdmin(t)
		key, verifier := seedSystemInfoRecoveryKey(t, cs)
		body := systemInfoBody(t, cs)
		var resp map[string]any
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		rk := resp["data"].(map[string]any)["security"].(map[string]any)["recovery_key"].(map[string]any)
		assert.Equal(t, true, rk["configured"])
		assert.EqualValues(t, 4, rk["generation"])
		assert.Equal(t, "RK-"+strings.ToUpper(verifier[:8]), rk["key_id"])
		assert.NotContains(t, strings.ToLower(body), verifier, "the response carries the whole verifier")
		assert.NotContains(t, strings.ToUpper(body), string(key), "the response carries the key")
	})
	t.Run("non-admin", func(t *testing.T) {
		cs := freshCoreS12(t)
		require.NoError(t, cs.StorageForTesting().SetRecoveryKeyRecord(context.Background(),
			&models.RecoveryKeyRecord{KeyHash: strings.Repeat("ab", 32), KeyVersion: 1}))
		body := systemInfoBody(t, cs)
		assert.NotContains(t, body, "recovery_key")
		assert.NotContains(t, body, "RK-ABABABAB")
	})
}
