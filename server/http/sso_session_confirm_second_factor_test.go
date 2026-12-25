package http

// sso_session_confirm_second_factor_test.go — ADR-135 D2 (SSO-MFA-STEPUP-1).
//
// A session minted without a second factor (an SSO login; here the password login
// of an account that enrolled TOTP afterwards, which goes through the same plain
// mint and carries the same SecondFactor=false row) is refused by a project that
// requires MFA. Confirming a Keyorix-held factor on that session stamps it, so the
// next request passes, at once: the refused request has already put the token in
// the auth cache, so this also proves the confirm refreshes that cache entry. A
// recovery code still opens the step-up window but does not stamp the session.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

var confirmIPSeq atomic.Int64

// confirmDo sends one request with the session bearer from its own address (the
// per-IP budgets must not decide any outcome here) and returns status and body.
func confirmDo(t *testing.T, r *voReplica, token, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		require.NoError(t, err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	ip := confirmIPSeq.Add(1)
	req.RemoteAddr = fmt.Sprintf("10.77.%d.%d:4321", byte(ip>>8), byte(ip))
	resp := httptest.NewRecorder()
	r.srv.Config.Handler.ServeHTTP(resp, req)
	out := map[string]any{}
	_ = json.Unmarshal(resp.Body.Bytes(), &out)
	return resp.Code, out
}

func TestSSOSession_ConfirmSecondFactor_ProjectMFA(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) { ssoConfirmSecondFactor(t, backend) })
	}
}

func ssoConfirmSecondFactor(t *testing.T, backend string) {
	w := newVOWorld(t, backend, false)
	c, ctx := w.a.c, context.Background()
	dev, token := w.users["dev"], w.tokens["dev"]
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "sc-dek.key", SaltPath: "sc-kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("sso-confirm-passphrase"))
	c.SetAuthEncryptor(enc) // TOTP enrolment refuses without at-rest encryption
	// Wired as server/bootstrap_token.go wires it: the confirm clears the stamped
	// session's auth-cache entry through this hook.
	c.SetTokenCacheClearer(customMiddleware.ClearTokenCacheIfCached)

	// Enrol TOTP on the live session (the session is kept, the stamp is not set).
	_, secret, err := c.BeginMFAEnrollment(ctx, dev)
	require.NoError(t, err)
	now := c.EffectiveNow()
	actCode, err := totp.GenerateCode(secret, now.Add(-30*time.Second))
	require.NoError(t, err)
	recovery, err := c.ActivateMFA(ctx, dev, actCode, voPassword, token)
	require.NoError(t, err)
	require.NotEmpty(t, recovery)

	require.NoError(t, w.a.db.Model(&models.Project{}).Where("id = ?", w.projectID).Update("require_mfa", true).Error)
	s := w.newSecret(t)
	read := fmt.Sprintf("/api/v1/secrets/%d", s.ID)

	st, body := confirmDo(t, w.a, token, http.MethodGet, read, nil)
	require.Equal(t, http.StatusForbidden, st, "an unstamped session is refused by an MFA project: %v", body)
	assert.Equal(t, "ProjectMFARequired", body["error"])
	assert.Contains(t, body["message"], "Confirm", "the refusal names the confirm action: %v", body["message"])
	assert.Contains(t, body["message"], "enrol", "and the enrol-first action: %v", body["message"])

	// A recovery code opens the step-up window but does not stamp (ADR-135 D2.1).
	st, body = confirmDo(t, w.a, token, http.MethodPost, "/api/v1/auth/mfa/stepup", map[string]string{"code": recovery[0]})
	require.Equal(t, http.StatusOK, st, "%v", body)
	data, _ := body["data"].(map[string]any)
	assert.Equal(t, false, data["session_second_factor"], "a recovery code must not stamp the session")
	st, _ = confirmDo(t, w.a, token, http.MethodGet, read, nil)
	require.Equal(t, http.StatusForbidden, st, "still refused after a recovery code")

	code, err := totp.GenerateCode(secret, c.EffectiveNow())
	require.NoError(t, err)
	st, body = confirmDo(t, w.a, token, http.MethodPost, "/api/v1/auth/mfa/stepup", map[string]string{"code": code})
	require.Equal(t, http.StatusOK, st, "%v", body)
	data, _ = body["data"].(map[string]any)
	assert.Equal(t, true, data["session_second_factor"], "a TOTP confirm stamps the calling session")

	st, body = confirmDo(t, w.a, token, http.MethodGet, read, nil)
	require.Equal(t, http.StatusOK, st, "the confirmed session passes at once (cache entry refreshed): %v", body)

	var confirmed int64
	require.NoError(t, w.a.db.Model(&models.AuditEvent{}).
		Where("event_type = ? AND user_id = ?", "auth.session_second_factor_confirmed", dev).Count(&confirmed).Error)
	assert.Equal(t, int64(1), confirmed, "one audit row for the one stamp")

	// A refresh keeps the stamp.
	refreshed, err := c.RefreshSession(ctx, token)
	require.NoError(t, err)
	st, body = confirmDo(t, w.a, refreshed.SessionToken, http.MethodGet, read, nil)
	require.Equal(t, http.StatusOK, st, "the rotated session keeps the stamp: %v", body)
}
