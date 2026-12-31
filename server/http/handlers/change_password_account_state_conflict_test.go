package handlers

// change_password_account_state_conflict_test.go — CORE-TAILS-DEC31-1 item 1:
// POST /auth/change-password whose transaction was refused because a suspension
// or lock committed while the password write was in flight
// (core.ErrUserAccountStateConflict from settlePasswordWriteState) answers 409
// with fixed wording saying the account state changed and the password was NOT
// changed. Red on main: 400 with clientSafe(err). The error text never reaches
// the body.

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

func TestChangePassword_AccountStateConflict_409(t *testing.T) {
	db := openLoginBudgetDB(t, sqlitetest.DSN("kxpwchangeconflict"))
	require.NoError(t, db.AutoMigrate(&models.PersonalAccessToken{}))
	var before models.User
	require.NoError(t, db.First(&before, 1).Error)

	// The sentinel as settlePasswordWriteState wraps it, with text a client must never see.
	const leak = "user 1: account became suspended during the password write"
	fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), &faultstorage.FaultSpec{
		Method: "SetAccountStateIfMatches", NthCall: 1, Kind: faultstorage.KindError,
		Err: fmt.Errorf("%s: %w", leak, core.ErrUserAccountStateConflict),
	})
	h := NewAuthHandler(core.NewKeyorixCore(fs), false)

	rec := changePasswordAs(t, h, lockoutOracleTestPassword, currentPwNew)
	require.True(t, fs.Fired(), "the account-state write was never reached")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())

	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "The account state changed while the password was being changed. The password was NOT changed.", body.Message)
	assert.NotContains(t, rec.Body.String(), leak, "the error text must not be echoed")
	assert.NotContains(t, rec.Body.String(), core.ErrUserAccountStateConflict.Error())

	var after models.User
	require.NoError(t, db.First(&after, 1).Error)
	assert.Equal(t, before.PasswordHash, after.PasswordHash, "the refused change must leave the password as it was")
}
