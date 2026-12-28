package handlers

// change_password_commit_outcome_test.go — CHANGEPW-OUTCOME-1 item 1: POST
// /auth/change-password whose transaction asked to commit and then failed, and
// whose read-back cannot confirm the change, answers the retryable 503 of
// sendStorageUnavailable (Retry-After, code storage_unavailable, the fixed text
// that does not claim nothing changed). Red on main: 400 "storage failed", a
// refusal for a change that had landed. The core half:
// TestChangePassword_CommitAckLost_UnconfirmedIs503.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

func TestChangePassword_CommitAckLost_503(t *testing.T) {
	db := openLoginBudgetDB(t, sqlitetest.DSN("kxpwchangeoutcome"))
	require.NoError(t, db.AutoMigrate(&models.PersonalAccessToken{}))
	var before models.User
	require.NoError(t, db.First(&before, 1).Error)

	// GetUser#1 is the handler path's read of the caller; #2 is the read-back.
	readBack := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), &faultstorage.FaultSpec{
		Method: "GetUser", NthCall: 2, Kind: faultstorage.KindError, Err: errors.New("injected: read-back failed"),
	})
	// No lockout policy here, so the change's transaction is the first one.
	commit := faultstorage.NewFaultyStorage(readBack, &faultstorage.FaultSpec{
		Method: "WithTransaction", NthCall: 1, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected: commit acknowledgement lost"),
	})
	h := NewAuthHandler(core.NewKeyorixCore(commit), false)

	rec := changePasswordAs(t, h, lockoutOracleTestPassword, currentPwNew)
	require.True(t, commit.Fired(), "the change's transaction was never reached")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.True(t, readBack.Fired(), "the read-back was never reached")
	assert.Equal(t, strconv.Itoa(storageUnavailableRetryAfterSeconds), rec.Header().Get("Retry-After"))
	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, storageUnavailableCode, body.Error)
	assert.Equal(t, core.StorageReadUnavailableMessage, body.Message)

	// The commit landed: the new hash and its audit row are both there.
	var after models.User
	require.NoError(t, db.First(&after, 1).Error)
	assert.NotEqual(t, before.PasswordHash, after.PasswordHash, "premise: the commit landed")
	var rows int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "auth.password_changed").Count(&rows).Error)
	assert.EqualValues(t, 1, rows, "the landed password has its audit row")
}
