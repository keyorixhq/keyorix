package handlers

// change_password_503_retry_test.go — INFOSEC-PWCHANGE-503-1 (#6084 review,
// DEEP-1 L3): both retryable 503s of POST /auth/change-password match what
// openapi.yaml declares for it, and a retry of the same request then changes the
// password exactly once:
//
//   - audit_unavailable: the audit log refused the auth.password_changed row,
//     nothing changed (AUDIT-PWCHANGE-1).
//   - storage_unavailable: the change asked to commit and the database did not
//     confirm it (here it rolled back), so the outcome was unknown; it was 400
//     "storage failed" before CHANGEPW-OUTCOME-1.
//
// The core half on both backends: TestChangePassword_CommitOutcomeUnknown_503ThenRetry_BothBackends.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// changePasswordAPIAs is changePasswordAs on the path the spec declares, so the
// response can be checked against openapi.yaml.
func changePasswordAPIAs(t *testing.T, h *AuthHandler, current, next string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"current_password": current, "new_password": next})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", bytes.NewReader(raw))
	req = req.WithContext(context.WithValue(req.Context(), middleware.GetUserContextKey(),
		&middleware.UserContext{UserID: 1, Username: "alice", Email: "alice@example.com"}))
	w := httptest.NewRecorder()
	h.ChangePassword(w, req)
	contracttest.AssertOpenAPIResponse(t, req, w)
	return w
}

func TestChangePassword_503MatchesSpecAndRetryChangesOnce(t *testing.T) {
	for _, tc := range []struct {
		name, code, message string
		retryAfter          int
		// arm wraps the store so the first change attempt fails; fired reports it did.
		arm func(inner corestorage.Storage) (s corestorage.Storage, fired func() bool)
	}{
		{
			name: "audit-refused", code: auditUnavailableCode, message: core.MutationAuditUnavailableMessage,
			retryAfter: auditUnavailableRetryAfterSeconds,
			arm: func(inner corestorage.Storage) (corestorage.Storage, func() bool) {
				// The change's auth.password_changed row is the first append.
				f := faultstorage.NewFaultyStorage(inner, &faultstorage.FaultSpec{
					Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New("injected: audit log refused the row"),
				})
				return f, f.Fired
			},
		},
		{
			name: "commit-rolled-back", code: storageUnavailableCode, message: core.StorageReadUnavailableMessage,
			retryAfter: storageUnavailableRetryAfterSeconds,
			arm: func(inner corestorage.Storage) (corestorage.Storage, func() bool) {
				// No lockout policy here, so the change's transaction is the first
				// one: it runs to its end, then rolls back and reports a failure.
				var calls atomic.Int32
				var fired atomic.Bool
				return storagetest.Hooked(inner, &storagetest.StoreHooks{WithTransaction: func(next corestorage.Storage, ctx context.Context, fn func(corestorage.Storage) error) error {
					if calls.Add(1) != 1 {
						return next.WithTransaction(ctx, fn)
					}
					return next.WithTransaction(ctx, func(tx corestorage.Storage) error {
						if err := fn(tx); err != nil {
							return err
						}
						fired.Store(true)
						return errors.New("injected: commit failed after the change asked to commit")
					})
				}}), fired.Load
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openLoginBudgetDB(t, sqlitetest.DSN("kxpw503retry"+tc.name))
			require.NoError(t, db.AutoMigrate(&models.PersonalAccessToken{}))
			var before models.User
			require.NoError(t, db.First(&before, 1).Error)
			pwChangedRows := func() int64 {
				var n int64
				require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "auth.password_changed").Count(&n).Error)
				return n
			}
			s, fired := tc.arm(store.NewLocalStorage(db))
			h := NewAuthHandler(core.NewKeyorixCore(s), false)

			rec := changePasswordAPIAs(t, h, lockoutOracleTestPassword, currentPwNew)
			require.True(t, fired(), "premise: the first change attempt was faulted")
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Equal(t, strconv.Itoa(tc.retryAfter), rec.Header().Get("Retry-After"))
			var body struct {
				Error   string `json:"error"`
				Message string `json:"message"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			assert.Equal(t, tc.code, body.Error)
			assert.Equal(t, tc.message, body.Message)
			var mid models.User
			require.NoError(t, db.First(&mid, 1).Error)
			require.Equal(t, before.PasswordHash, mid.PasswordHash, "premise: nothing changed on the first attempt")
			require.EqualValues(t, 0, pwChangedRows())

			// The same request again: it changes the password, once.
			rec = changePasswordAPIAs(t, h, lockoutOracleTestPassword, currentPwNew)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var after models.User
			require.NoError(t, db.First(&after, 1).Error)
			assert.NotEqual(t, before.PasswordHash, after.PasswordHash, "the retry changed the password")
			assert.EqualValues(t, 1, pwChangedRows(), "the password changed exactly once")
		})
	}
}
