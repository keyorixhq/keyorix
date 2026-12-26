package handlers

// change_password_audit_unavailable_test.go — AUDIT-PWCHANGE-1: POST
// /auth/change-password whose auth.password_changed row the audit log refuses
// answers like every other fail-closed audited mutation (sendAuditUnavailable:
// 503, Retry-After, code audit_unavailable, the fixed message) and changes
// nothing: the password hash, password_changed_at and the caller's other
// sessions stay. Red on main: the change committed first, the row was appended
// afterwards with its result discarded, and the request answered 200.
// The core half: TestChangePassword_AuditRefused_PasswordUnchanged.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

func TestChangePassword_AuditOutage_503NothingChanged(t *testing.T) {
	db := openLoginBudgetDB(t, sqlitetest.DSN("kxpwchangeaudit"))
	require.NoError(t, db.AutoMigrate(&models.PersonalAccessToken{}))
	exp := time.Now().Add(time.Hour)
	require.NoError(t, db.Create(&models.Session{UserID: 1, SessionToken: "pwchange-audit-other", ExpiresAt: &exp}).Error)
	var before models.User
	require.NoError(t, db.First(&before, 1).Error)

	// The change writes no audit row before its own transaction, so the first
	// append is the transaction's auth.password_changed row.
	faulty := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), &faultstorage.FaultSpec{
		Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New("injected: audit log refused the row"),
	})
	h := NewAuthHandler(core.NewKeyorixCore(faulty), false)

	rec := changePasswordAs(t, h, lockoutOracleTestPassword, currentPwNew)
	require.True(t, faulty.Fired(), "the change's audit write was never reached")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, strconv.Itoa(auditUnavailableRetryAfterSeconds), rec.Header().Get("Retry-After"))
	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, auditUnavailableCode, body.Error)
	assert.Equal(t, core.MutationAuditUnavailableMessage, body.Message)

	var after models.User
	require.NoError(t, db.First(&after, 1).Error)
	assert.Equal(t, before.PasswordHash, after.PasswordHash, "the password changed although its audit row was refused")
	assert.Equal(t, before.PasswordChangedAt == nil, after.PasswordChangedAt == nil, "password_changed_at moved")
	var sessions, rows int64
	require.NoError(t, db.Model(&models.Session{}).Where("user_id = ?", 1).Count(&sessions).Error)
	assert.EqualValues(t, 1, sessions, "the other session was ended although nothing changed")
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "auth.password_changed").Count(&rows).Error)
	assert.Zero(t, rows)
}
