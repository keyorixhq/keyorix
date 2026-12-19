package handlers

// secrets_share_render_errmap_test.go — ERRMAP-CATALOG-NOV-1 item 3. The waiver rows of
// the stateful fuzzer for restoreSecret, renderSecretTemplate and shareSecret named
// concrete inputs (restore of a non-deleted / absent secret, a schema-valid template that
// fails to render, a self-share / duplicate share / unknown target). Each input is driven
// through the real handler here; the answer is pinned so that a regression to a 500 is a
// failing test, not a fuzzer waiver.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/errlogcheck"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestRestoreSecret_RefusalsAnswerTheirStatus(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	w := seedErrmapWorld(t, cs, db)
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)

	// A secret soft-deleted under a live environment, and one whose environment is gone too.
	deleted := &models.SecretNode{Name: "restore-me", ProjectID: w.projectA, EnvironmentID: w.envA, OwnerID: secretsAdminID, Type: "static", Status: "active"}
	require.NoError(t, db.Create(deleted).Error)
	require.NoError(t, db.Delete(deleted).Error)
	orphanEnv := &models.Environment{Name: "doomed-env", ProjectID: w.projectA}
	require.NoError(t, db.Create(orphanEnv).Error)
	orphan := &models.SecretNode{Name: "orphaned", ProjectID: w.projectA, EnvironmentID: orphanEnv.ID, OwnerID: secretsAdminID, Type: "static", Status: "active"}
	require.NoError(t, db.Create(orphan).Error)
	require.NoError(t, db.Delete(orphan).Error)
	require.NoError(t, db.Delete(orphanEnv).Error)

	cases := []struct {
		name   string
		id     string
		status int
	}{
		{"live secret: nothing to restore", uintStrS28(w.suspendedSecret), http.StatusConflict},
		{"absent secret", "987654", http.StatusNotFound},
		{"parent environment deleted", uintStrS28(orphan.ID), http.StatusConflict},
		{"deleted secret restores", uintStrS28(deleted.ID), http.StatusOK},
	}
	logRec := errlogcheck.RecordErrors(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mark := logRec.Mark()
			rec := httptest.NewRecorder()
			h.RestoreSecret(rec, withChiParam(errmapJSON(http.MethodPost, ""), "id", tc.id))
			assert.Equal(t, tc.status, rec.Code, rec.Body.String())
			errlogcheck.RequireStatus(t, errlogcheck.Default(), "restore-secret-refusals", logRec, mark, tc.status, tc.name)
		})
	}
}

func TestRenderTemplate_FailuresAnswerTheirStatus(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	w := seedErrmapWorld(t, cs, db)
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)

	cases := []struct {
		name     string
		template string
		status   int
	}{
		{"no placeholders", "plain text", http.StatusOK},
		{"unterminated placeholder", "x ${secret:errmap-env/db", http.StatusBadRequest},
		{"empty placeholder", "x ${secret:}", http.StatusBadRequest},
		{"placeholder without an environment", "x ${secret:db}", http.StatusBadRequest},
		{"unknown environment", "x ${secret:nowhere/db}", http.StatusNotFound},
		{"unknown secret", "x ${secret:errmap-env/nothing}", http.StatusNotFound},
	}
	logRec := errlogcheck.RecordErrors(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mark := logRec.Mark()
			rec := httptest.NewRecorder()
			body := fmt.Sprintf(`{"template":%q}`, tc.template)
			h.RenderTemplate(rec, withChiParam(errmapJSON(http.MethodPost, body), "id", uintStrS28(w.projectA)))
			assert.Equal(t, tc.status, rec.Code, rec.Body.String())
			errlogcheck.RequireStatus(t, errlogcheck.Default(), "render-template-refusals", logRec, mark, tc.status, tc.name)
		})
	}
}

func TestShareSecret_RefusalsAnswerTheirStatus(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	// The sharer (user 1, the owner) and the recipient (user 2) both hold a role in project 1.
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "default"}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 1, ProjectID: 1}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 2, RoleID: 1, ProjectID: 1}).Error)
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "share-target", UsernameFolded: "share-target",
		Email: "share-target@example.com", EmailFolded: "share-target@example.com", AccountState: "active"}).Error)
	require.NoError(t, db.Create(&models.SecretNode{ID: 101, Name: "share-me", IsSecret: true, OwnerID: 1, ProjectID: 1}).Error)
	// A recipient deleted after being granted a role: the soft delete leaves the user_roles
	// row, so the project-membership check still sees a grant while the user row is gone
	// (#4641: the nightly strict fuzz found this as an undeclared 500).
	gone := &models.User{ID: 3, Username: "share-gone", UsernameFolded: "share-gone",
		Email: "share-gone@example.com", EmailFolded: "share-gone@example.com", AccountState: "active"}
	require.NoError(t, db.Create(gone).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 3, RoleID: 1, ProjectID: 1}).Error)
	require.NoError(t, db.Delete(gone).Error)
	h, err := NewShareHandler(cs)
	require.NoError(t, err)

	// An expired secret: core reads it before it judges ownership and answers
	// ErrSecretExpired, in no errclass class (#4786, the nightly strict fuzz; sibling of
	// #4653). It is answered 404 like an absent secret, so a non-owner learns nothing
	// about which ids are expired.
	past := time.Now().Add(-time.Hour)
	require.NoError(t, db.Create(&models.SecretNode{ID: 102, Name: "expired", IsSecret: true, OwnerID: 1, ProjectID: 1, Expiration: &past}).Error)
	require.NoError(t, db.Create(&models.Group{ID: 10, Name: "share-group"}).Error)
	require.NoError(t, db.Create(&models.GroupRole{GroupID: 10, RoleID: 1, ProjectID: 1}).Error)

	cases := []struct {
		name   string
		secret string
		body   string
		status int
	}{
		{"expired secret, user recipient", "102", `{"recipient_id":2,"permission":"read"}`, http.StatusNotFound},
		{"expired secret, group recipient", "102", `{"recipient_id":10,"is_group":true,"permission":"read"}`, http.StatusNotFound},
		{"share with a project member", "101", `{"recipient_id":2,"permission":"read"}`, http.StatusCreated},
		{"duplicate share", "101", `{"recipient_id":2,"permission":"read"}`, http.StatusCreated},
		{"self-share", "101", `{"recipient_id":1,"permission":"read"}`, http.StatusBadRequest},
		{"unknown recipient", "101", `{"recipient_id":99999,"permission":"read"}`, http.StatusForbidden},
		{"deleted recipient with a surviving grant", "101", `{"recipient_id":3,"permission":"read"}`, http.StatusForbidden},
		{"unknown group", "101", `{"recipient_id":99999,"is_group":true,"permission":"read"}`, http.StatusForbidden},
		{"absent secret", "987654", `{"recipient_id":2,"permission":"read"}`, http.StatusNotFound},
		{"expiry in the past", "101", `{"recipient_id":2,"permission":"read","expires_at":"2001-01-01T00:00:00Z"}`, http.StatusBadRequest},
	}
	logRec := errlogcheck.RecordErrors(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mark := logRec.Mark()
			req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body)), "id", tc.secret))
			rec := httptest.NewRecorder()
			h.ShareSecret(rec, req)
			assert.Equal(t, tc.status, rec.Code, rec.Body.String())
			errlogcheck.RequireStatus(t, errlogcheck.Default(), "share-secret-refusals", logRec, mark, tc.status, tc.name)
		})
	}
}
