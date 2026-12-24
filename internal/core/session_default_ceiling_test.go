package core

// session_default_ceiling_test.go — ADR-135 D1: with no session block in the config
// (the server wires cfg.Session.GetAccessTTL / GetAbsoluteTTL into SetSessionTTLs,
// server/wire_session.go) every interactive login gets a 12h absolute ceiling, and
// the default 24h access window is cut to it. A session stored before the upgrade
// with no ceiling gets CreatedAt + ceiling at its first refresh and is refused past it.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// useDefaultSessionConfig wires the session lifetimes exactly as the server does for
// a config with no session block.
func useDefaultSessionConfig(c *KeyorixCore) {
	var def config.SessionConfig
	c.SetSessionTTLs(def.GetAccessTTL(), def.GetAbsoluteTTL())
}

// requireDefaultCeiling checks a minted session carries the 12h ceiling from a login
// that happened between before and after, and that its first access window (24h by
// default) was cut to it.
func requireDefaultCeiling(t *testing.T, s *models.Session, before, after time.Time) {
	t.Helper()
	require.NotNil(t, s)
	require.NotNil(t, s.AbsoluteExpiresAt, "a default config mints a ceiling")
	abs := s.AbsoluteExpiresAt.UTC()
	require.False(t, abs.Before(before.UTC().Add(12*time.Hour)), "ceiling %s is earlier than login+12h", abs)
	require.False(t, abs.After(after.UTC().Add(12*time.Hour)), "ceiling %s is later than login+12h", abs)
	require.NotNil(t, s.ExpiresAt)
	require.True(t, s.ExpiresAt.UTC().Equal(abs), "the 24h access window is clamped to the 12h ceiling")
}

func TestDefaultConfig_EveryLoginMintsA12hCeiling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("password", func(t *testing.T) {
		t.Parallel()
		c, _, fixed := newMFATestCore(t)
		useDefaultSessionConfig(c)
		s, _, err := c.Login(ctx, &LoginRequest{Username: "alice", Password: mfaTestPassword})
		require.NoError(t, err)
		requireDefaultCeiling(t, s, fixed, fixed)
	})

	t.Run("second factor (TOTP)", func(t *testing.T) {
		t.Parallel()
		c, _, fixed := newMFATestCore(t)
		useDefaultSessionConfig(c)
		_, secret, err := c.BeginMFAEnrollment(ctx, 1)
		require.NoError(t, err)
		actCode, err := totp.GenerateCode(secret, fixed.Add(-30*time.Second))
		require.NoError(t, err)
		_, err = c.ActivateMFA(ctx, 1, actCode, mfaTestPassword, "")
		require.NoError(t, err)
		code, err := totp.GenerateCode(secret, fixed)
		require.NoError(t, err)
		ch, err := c.CreateMFAChallenge(ctx, 1)
		require.NoError(t, err)
		s, _, _, err := c.VerifyMFALogin(ctx, ch, code, "ua", "198.51.100.7")
		require.NoError(t, err)
		requireDefaultCeiling(t, s, fixed, fixed)
	})

	t.Run("passkey second step", func(t *testing.T) {
		t.Parallel()
		c, db := newWebAuthnSpecTestCore(t)
		useDefaultSessionConfig(c)
		seedSpecCredential(t, c, db, 1)
		ch, err := c.CreateMFAChallenge(ctx, 1)
		require.NoError(t, err)
		parsed, challenge := specLoginAssertion(t)
		token, err := c.storeWebAuthnSession(ctx, 1, "login", &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
		require.NoError(t, err)
		now := c.now()
		s, _, _, err := c.FinishWebAuthnLogin(ctx, ch, token, "ua", "198.51.100.7", parsed)
		require.NoError(t, err)
		requireDefaultCeiling(t, s, now, now)
	})

	t.Run("passwordless passkey", func(t *testing.T) {
		t.Parallel()
		c, db := newWebAuthnSpecTestCore(t)
		useDefaultSessionConfig(c)
		seedSpecCredential(t, c, db, 1)
		parsed, challenge := specLoginAssertion(t)
		parsed.Response.UserHandle = specWebAuthnID(1)
		token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
		require.NoError(t, err)
		now := c.now()
		s, _, _, err := c.FinishWebAuthnPasswordlessLogin(ctx, token, "ua", "198.51.100.7", parsed)
		require.NoError(t, err)
		requireDefaultCeiling(t, s, now, now)
	})

	t.Run("SSO (SAML)", func(t *testing.T) {
		t.Parallel()
		w := newJITMintWorld(t)
		useDefaultSessionConfig(w.c)
		before := time.Now()
		s, err := w.acs()
		after := time.Now()
		require.NoError(t, err)
		requireDefaultCeiling(t, s, before, after)
	})

	t.Run("SSO (OIDC)", func(t *testing.T) {
		t.Parallel()
		c, st, key, p := ssoTestCore(t)
		useDefaultSessionConfig(c)
		const nonce = "nonce-default-ceiling"
		idToken := signToken(t, key, "kid-1", jwt.MapClaims{
			"iss": "https://idp.test", "aud": "client-1", "sub": "okta|81",
			"email": "ceiling@x.io", "email_verified": true, "nonce": nonce,
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, idToken)
		}))
		defer ts.Close()
		p.OAuth.Endpoint.TokenURL = ts.URL

		st.On("ConsumeSSOLoginState", mock.Anything, "state-ceiling").Return(
			&models.SSOLoginState{Provider: "okta", Nonce: nonce, ExpiresAt: time.Now().Add(time.Minute)}, nil)
		st.On("GetUserByExternalID", mock.Anything, "sso:okta:okta|81").Return(&models.User{ID: 81, IsActive: true, AccountState: "active"}, nil)
		minted := captureCreatedSession(st)
		st.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)
		st.On("UpdateLastLogin", mock.Anything, uint(81), mock.Anything).Return(nil)

		before := time.Now()
		_, _, _, err := c.CompleteSSO(ctx, "okta", "auth-code", "state-ceiling", "ua", "1.2.3.4")
		after := time.Now()
		require.NoError(t, err)
		requireDefaultCeiling(t, minted, before, after)
	})
}

// A row stored before the upgrade has no ceiling. Its first refresh gives it
// CreatedAt + ceiling, clamps the new access window to that, and carries it onward.
func TestRefreshSession_LegacyRowWithoutCeilingIsBackfilledFromCreatedAt(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	captured := captureRotatedSession(store, 7)
	c := newSessionCore(store, 24*time.Hour, 12*time.Hour)

	created := sessionTestNow.Add(-2 * time.Hour)
	oldExpiry := sessionTestNow.Add(-time.Minute)
	old := &models.Session{ID: 7, UserID: 1, SessionToken: "old", FamilyID: "fam-1", CreatedAt: created, ExpiresAt: &oldExpiry}
	store.On("GetSessionAny", mock.Anything, "old").Return(old, nil)
	store.On("GetUser", mock.Anything, uint(1)).Return(&models.User{ID: 1, IsActive: true, AccountState: AccountActive}, nil)

	_, err := c.RefreshSession(context.Background(), "old")
	require.NoError(t, err)
	want := created.Add(12 * time.Hour)
	require.NotNil(t, captured.AbsoluteExpiresAt, "the legacy row gets a ceiling at its first refresh")
	require.True(t, want.Equal(*captured.AbsoluteExpiresAt), "ceiling = CreatedAt + 12h, got %s", captured.AbsoluteExpiresAt)
	require.True(t, want.Equal(*captured.ExpiresAt), "the 24h window is clamped to the backfilled ceiling")
}

// A legacy row whose CreatedAt + ceiling has already passed is refused like any
// session past its ceiling, and deleted.
func TestRefreshSession_LegacyRowPastBackfilledCeilingIsRefused(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newSessionCore(store, 24*time.Hour, 12*time.Hour)

	created := sessionTestNow.Add(-13 * time.Hour)
	oldExpiry := sessionTestNow.Add(time.Hour)
	old := &models.Session{ID: 7, UserID: 1, SessionToken: "old", CreatedAt: created, ExpiresAt: &oldExpiry}
	store.On("GetSessionAny", mock.Anything, "old").Return(old, nil)
	store.On("DeleteSession", mock.Anything, uint(7)).Return(nil)

	_, err := c.RefreshSession(context.Background(), "old")
	require.Error(t, err)
	require.Contains(t, err.Error(), "session lifetime exceeded; re-authentication required")
	store.AssertCalled(t, "DeleteSession", mock.Anything, uint(7))
	store.AssertNotCalled(t, "RotateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "GetUser", mock.Anything, mock.Anything)
}

// The upgrade itself, on the real stores: a session minted while the install had
// no ceiling, then the server restarted on a config with no session block. The
// first refresh writes CreatedAt + 12h into the replacement row; once that time
// has passed the next refresh is refused and the row deleted.
func TestRefreshSession_UpgradeBackfillsCeilingOnRealStores(t *testing.T) {
	t.Parallel()
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		ctx := context.Background()
		c, db, fixed := mk(t)
		c.SetSessionTTLs(24*time.Hour, 0) // before the upgrade: no ceiling
		legacy, _, err := c.Login(ctx, &LoginRequest{Username: "alice", Password: mfaTestPassword})
		require.NoError(t, err)
		require.Nil(t, legacy.AbsoluteExpiresAt, "pre-upgrade rows carry no ceiling")
		created := fixed.Add(-2 * time.Hour)
		require.NoError(t, db.Model(&models.Session{}).Where("id = ?", legacy.ID).Update("created_at", created).Error)

		useDefaultSessionConfig(c) // after the upgrade
		refreshed, err := c.RefreshSession(ctx, legacy.SessionToken)
		require.NoError(t, err)
		var row models.Session
		require.NoError(t, db.First(&row, refreshed.ID).Error)
		require.NotNil(t, row.AbsoluteExpiresAt, "the stored replacement row has the backfilled ceiling")
		require.True(t, created.Add(12*time.Hour).Equal(row.AbsoluteExpiresAt.UTC()), "ceiling = CreatedAt + 12h, got %s", row.AbsoluteExpiresAt)

		// Past the backfilled ceiling: refused like any session past its ceiling.
		late := created.Add(12*time.Hour + time.Minute)
		c.now = func() time.Time { return late }
		_, err = c.RefreshSession(ctx, refreshed.SessionToken)
		require.ErrorContains(t, err, "session lifetime exceeded")
		var left int64
		require.NoError(t, db.Model(&models.Session{}).Where("id = ?", refreshed.ID).Count(&left).Error)
		require.Zero(t, left, "the session past its ceiling is deleted")
	})
}
