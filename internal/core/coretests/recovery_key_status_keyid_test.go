// recovery_key_status_keyid_test.go: ADR-108 Amendment 1 T6. The recovery-key
// status carries the key id ("RK-" and the first 8 hex characters of the stored
// verifier) next to the generation, never the verifier itself. Checked on the
// JSON /system/info serves.
package coretests

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func recoveryKeyStatusJSON(t *testing.T, keyHash string) (string, map[string]any) {
	t.Helper()
	c, db := newRecoveryKeyStatusTestCore(t)
	require.NoError(t, db.Create(&models.RecoveryKeyRecord{ID: 1, KeyHash: keyHash, KeyVersion: 3}).Error)
	status, err := c.GetRecoveryKeyStatus(context.Background())
	require.NoError(t, err)
	b, err := json.Marshal(status)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return string(b), m
}

// Red on main: no key_id.
func TestGetRecoveryKeyStatus_KeyID(t *testing.T) {
	k, err := recoverykey.GenerateSymbols()
	require.NoError(t, err)
	verifier := recoverykey.HashNormalized(k)
	body, m := recoveryKeyStatusJSON(t, verifier)
	assert.Equal(t, "RK-"+strings.ToUpper(verifier[:8]), m["key_id"])
	assert.EqualValues(t, 3, m["generation"])
	assert.NotContains(t, strings.ToLower(body), verifier, "the status carries the whole verifier")
	assert.NotContains(t, strings.ToUpper(body), string(k), "the status carries the key")
}

// A verifier too short for an id gives no key_id rather than a panic.
func TestGetRecoveryKeyStatus_ShortVerifier_NoKeyID(t *testing.T) {
	_, m := recoveryKeyStatusJSON(t, "x")
	assert.NotContains(t, m, "key_id")
	assert.Equal(t, true, m["configured"])
}
