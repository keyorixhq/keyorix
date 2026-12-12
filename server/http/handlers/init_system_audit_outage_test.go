package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// POST /system/init writes the first admin's user.created and project.created audit rows
// inside the bootstrap transaction. When the audit log refuses one of them nothing is
// initialised and the token stays armed, so the answer is the retryable 503 with
// Retry-After (sendAuditUnavailable), not the 500 "Failed to initialize system" of an
// unclassified fault. The refusal is a real trigger on audit_events, so it travels the
// whole path core -> storage -> handler and nothing here fakes the error type.
func TestInitSystem_AuditWriteRefused_Is503NotInternalError(t *testing.T) {
	for _, event := range []string{core.EventUserCreated, core.EventProjectCreated} {
		t.Run(event, func(t *testing.T) {
			ls := freshLocalStorageS12(t)
			require.NoError(t, ls.DB().Exec("CREATE TRIGGER init_audit_outage BEFORE INSERT ON audit_events FOR EACH ROW"+
				" WHEN NEW.event_type = '"+event+"'"+
				" BEGIN SELECT RAISE(ABORT, 'injected audit outage'); END").Error)
			c := core.NewKeyorixCore(ls)
			c.SetBootstrapToken("correct-token")
			h := NewAuthHandler(c, false)

			body := `{"username":"admin","email":"admin@example.com","password":"Kx7!Bootstrap-Pwd"}`
			req := httptest.NewRequest(http.MethodPost, "/system/init", strings.NewReader(body))
			req.Header.Set("X-Keyorix-Bootstrap-Token", "correct-token")
			w := httptest.NewRecorder()
			h.InitSystem(w, req)

			require.Equal(t, http.StatusServiceUnavailable, w.Code, "body: %s", w.Body.String())
			assert.NotEmpty(t, w.Header().Get("Retry-After"))
			assert.Contains(t, w.Body.String(), auditUnavailableCode)
			assert.NotContains(t, w.Body.String(), "injected audit outage", "the driver cause must not reach the client")
			assert.NotContains(t, w.Body.String(), "Failed to initialize system")

			var users int64
			require.NoError(t, ls.DB().Model(&models.User{}).Count(&users).Error)
			assert.Zero(t, users, "a refused audit row must leave no admin behind")

			// The token stays armed: once the outage ends the same call initialises.
			require.NoError(t, ls.DB().Exec("DROP TRIGGER init_audit_outage").Error)
			req = httptest.NewRequest(http.MethodPost, "/system/init", strings.NewReader(body))
			req.Header.Set("X-Keyorix-Bootstrap-Token", "correct-token")
			w = httptest.NewRecorder()
			h.InitSystem(w, req)
			assert.Equal(t, http.StatusOK, w.Code, "retry after the outage: %s", w.Body.String())
		})
	}
}
