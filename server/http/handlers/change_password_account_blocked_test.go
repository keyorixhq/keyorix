package handlers

// change_password_account_blocked_test.go — ACCOUNT-STATE-TAILS-1 item 3: POST
// /auth/change-password whose account became suspended, inactive or deleted while
// the change was in flight (core.ErrUserAccountStateConflict, ADR-139) answers a
// 403 with the stable label AccountBlocked, not the 400 of a bad request; nothing
// changed. Red on main: 400 with the wrapped core text. The core half (the real
// interleaving): TestC12_ChangePassword_vs_SuspendUser.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

func TestChangePassword_AccountBlockedDuringChange_403(t *testing.T) {
	db := openLoginBudgetDB(t, sqlitetest.DSN("kxpwchangeblocked"))
	require.NoError(t, db.AutoMigrate(&models.PersonalAccessToken{}))
	var before models.User
	require.NoError(t, db.First(&before, 1).Error)

	// The password write's conditional state write reports what settlePasswordWriteState
	// returns when a SuspendUser committed after the read.
	st := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), &faultstorage.FaultSpec{
		Method: "SetAccountStateIfMatches", NthCall: 1, Kind: faultstorage.KindError,
		Err: fmt.Errorf("user 1: account became suspended during the password write: %w", core.ErrUserAccountStateConflict),
	})
	h := NewAuthHandler(core.NewKeyorixCore(st), false)

	rec := changePasswordAs(t, h, lockoutOracleTestPassword, currentPwNew)
	require.True(t, st.Fired(), "the password write's state write was never reached")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	// Literals, not the constants: the wire contract (openapi.yaml) is the label.
	assert.Equal(t, "AccountBlocked", body.Error)
	assert.Equal(t, "account is suspended or inactive; the password was not changed", body.Message)
	assert.NotContains(t, rec.Body.String(), "user 1", "the core text does not reach the client")

	var after models.User
	require.NoError(t, db.First(&after, 1).Error)
	assert.Equal(t, before.PasswordHash, after.PasswordHash, "the refused change rolled back")
	var rows int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "auth.password_changed").Count(&rows).Error)
	assert.Zero(t, rows, "no password_changed row for a change that did not happen")
}
