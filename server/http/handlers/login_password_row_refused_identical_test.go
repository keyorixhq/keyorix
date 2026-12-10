package handlers

// login_password_row_refused_identical_test.go — AUDIT-OUTAGE-FOLLOWUP-1 item 3: the
// password-only login (POST /auth/login, no second factor) commits its session with
// its auth.login row; when the audit log refuses that row, no session exists and the
// answer is byte-for-byte a wrong password's (status, body, headers, lockout columns),
// at every counter position including the attempt that trips the lock. A delivered
// login leaves exactly one auth.login row: the transport no longer writes a second
// one after delivery.
//
// Red on main: the session committed alone and auth.login was written after delivery,
// so a refused row still answered 200 with a session.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
	"github.com/keyorixhq/keyorix/server/http/handlers/httpx"
)

// newPasswordAuditRefusalEnv is newMFAAuditRefusalEnv without the second factor:
// "alice" signs in with her password alone, and r refuses the rows it names.
func newPasswordAuditRefusalEnv(t *testing.T, r *loginRowRefusal, priorFailures int) (*AuthHandler, *gorm.DB) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	db := sqlitetest.Open(t, "kxpwauditrefusal")
	require.NoError(t, db.AutoMigrate(
		&models.User{}, &models.Session{}, &models.AuditEvent{}, &models.LoginAttempt{},
		&models.Role{}, &models.Permission{}, &models.RolePermission{}, &models.UserRole{}, &models.Notification{},
	))
	hash, err := bcrypt.GenerateFromPassword([]byte(identityFailClosedTestPassword), bcrypt.MinCost)
	require.NoError(t, err)
	fixed := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)
	u := &models.User{
		ID: 1, Username: "alice", UsernameFolded: "alice", Email: "alice@example.com", EmailFolded: "alice@example.com",
		PasswordHash: string(hash), AccountState: "active", FailedLoginAttempts: priorFailures,
	}
	if priorFailures > 0 {
		last := fixed.Add(-time.Minute)
		u.LastFailedLoginAt = &last
	}
	require.NoError(t, db.Create(u).Error)

	c := core.NewKeyorixCore(r.wrap(store.NewLocalStorage(db)))
	c.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: 3, Window: time.Hour, BaseCooldown: 15 * time.Minute, MaxCooldown: time.Hour,
	})
	c.SetClockForTesting(func() time.Time { return fixed })
	return NewAuthHandler(c, false), db
}

func postPasswordLogin(t *testing.T, h *AuthHandler, password string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"username": "alice", "password": password})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	h.Login(w, httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(body)))
	return w
}

func TestLogin_PasswordOnlyLoginRowRefusedIsIdenticalToAWrongPassword(t *testing.T) {
	for prior := range 3 {
		ch, dbc := newPasswordAuditRefusalEnv(t, &loginRowRefusal{eventType: "auth.login"}, prior)
		control := observeHTTP(t, dbc, postPasswordLogin(t, ch, "wrong-password-xyz"))

		pr := &loginRowRefusal{eventType: "auth.login"}
		ph, dbp := newPasswordAuditRefusalEnv(t, pr, prior)
		probe := observeHTTP(t, dbp, postPasswordLogin(t, ph, identityFailClosedTestPassword))

		require.Positive(t, pr.hits.Load(), "prior=%d: the auth.login row was never written inside the login's transaction", prior)
		require.Equal(t, http.StatusUnauthorized, control.status)
		requireIdenticalResponse(t, control, probe, "login/password-only")
		requireNoSession(t, dbp)
		if prior == 2 {
			require.True(t, probe.lockout.locked, "the attempt that trips the lock trips it for a refused row too")
		}
	}
}

func TestLogin_PasswordOnlyLoginWritesOneLoginRow(t *testing.T) {
	h, db := newPasswordAuditRefusalEnv(t, &loginRowRefusal{}, 0)
	w := postPasswordLogin(t, h, identityFailClosedTestPassword)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	httpx.DrainBackgroundGoroutines()
	var n int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ? AND user_id = ?", "auth.login", 1).Count(&n).Error)
	require.EqualValues(t, 1, n, "one auth.login row per delivered login, committed with its session")
}
