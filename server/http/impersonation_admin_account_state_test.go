package http

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// TestImpersonation_AdminAccountStateEndsSession drives an impersonation
// session through the real router: once the impersonating admin's account
// leaves the active state, the session is refused on the validator's slow
// path (the auth-cache entry is cleared first, so the request re-validates
// from storage). A restricted admin (pending_first_login,
// password_reset_required) is refused as a suspended one is; an admin who
// stays active keeps the session.
func TestImpersonation_AdminAccountStateEndsSession(t *testing.T) {
	cases := []struct {
		name       string
		setState   func(ctx context.Context, c *core.KeyorixCore, adminID uint) error
		wantStatus int
	}{
		{"password_reset_required", func(ctx context.Context, c *core.KeyorixCore, adminID uint) error {
			return c.RequirePasswordReset(ctx, adminID, adminID)
		}, http.StatusUnauthorized},
		{"pending_first_login", func(ctx context.Context, c *core.KeyorixCore, adminID uint) error {
			return c.Storage().SetAccountState(ctx, adminID, core.AccountPendingFirstLogin, time.Now())
		}, http.StatusUnauthorized},
		{"suspended", func(ctx context.Context, c *core.KeyorixCore, adminID uint) error {
			return c.Storage().SetAccountState(ctx, adminID, core.AccountSuspended, time.Now())
		}, http.StatusUnauthorized},
		{"active", func(context.Context, *core.KeyorixCore, uint) error { return nil }, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, i18n.InitializeForTesting())
			defer i18n.ResetForTesting()

			cfg := &config.Config{Server: config.ServerConfig{HTTP: config.ServerInstanceConfig{Enabled: true, Port: "8080"}}}
			testCore := newTestCore(t)
			_ = createTestToken(t, testCore) // seeds testadmin (admin role)
			ctx := context.Background()
			admin, err := testCore.Storage().GetUserByUsername(ctx, "testadmin")
			require.NoError(t, err)
			targetUser, err := testCore.CreateUser(ctx, &core.CreateUserRequest{
				Username: "target", Email: "target@example.com", Password: "CorrectHorseBattery9!",
			})
			require.NoError(t, err)

			router, err := NewRouter(cfg, testCore)
			require.NoError(t, err)
			server := httptest.NewServer(router)
			defer server.Close()

			client := newCookieClient(t)
			loginResp := loginViaHTTP(t, client, server.URL, "testadmin", "TestPassword123!")
			_ = loginResp.Body.Close()
			require.Equal(t, http.StatusOK, loginResp.StatusCode)

			startBody, _ := json.Marshal(map[string]uint{"user_id": targetUser.ID})
			startReq, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/admin/impersonate", bytes.NewReader(startBody))
			require.NoError(t, err)
			startReq.Header.Set("Content-Type", "application/json")
			startReq.Header.Set("X-CSRF-Token", csrfCookieValue(t, client, server.URL))
			startResp, err := client.Do(startReq)
			require.NoError(t, err)
			_ = startResp.Body.Close()
			require.Equal(t, http.StatusOK, startResp.StatusCode)

			var sessionToken string
			for _, c := range client.Jar.Cookies(mustParseURL(t, server.URL)) {
				if c.Name == "kx_session" {
					sessionToken = c.Value
				}
			}
			require.NotEmpty(t, sessionToken)

			listTokens := func() int {
				r, err := client.Get(server.URL + "/api/v1/auth/tokens")
				require.NoError(t, err)
				_ = r.Body.Close()
				return r.StatusCode
			}
			require.Equal(t, http.StatusOK, listTokens(), "the impersonation session works before the state change")

			require.NoError(t, tc.setState(ctx, testCore, admin.ID))
			// Drop the cache entry so the next request re-validates from storage.
			customMiddleware.ClearTokenCacheForToken(sessionToken)

			require.Equal(t, tc.wantStatus, listTokens(), "impersonating admin in state %s", tc.name)
		})
	}
}
