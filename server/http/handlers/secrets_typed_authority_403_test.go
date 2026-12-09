package handlers

// #5313 (REST half): SetAutoRotate and ClassifySecret answered 500 for a typed
// permission refusal (core's admin-authority refusal, the restricted-label gate)
// because their error switch had no isPermissionRefusal case. A refusal is 403 with
// the fixed access-denied text, never the core error text, and nothing is written.

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestSetAutoRotate_UnbindWithoutAdminAuthorityIs403(t *testing.T) {
	h, db, fx := newSecretsHandlerWithDB(t, "en")
	// secretsPlainID holds secrets.write at the project but no admin role.
	seedOwnerWriteRole(t, db, secretsPlainID, fx.projectID)
	require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", fx.secretID).
		Updates(map[string]any{"rotation_backend": "pg", "rotation_ref": "app_svc"}).Error)

	w := secretsDo(h.SetAutoRotate, http.MethodPatch, `{"enabled":false}`, fx.id(), secretsPlainID)

	assert.Equal(t, http.StatusForbidden, w.Code, "body: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), errAccessDenied)
	assert.NotContains(t, w.Body.String(), "admin authority", "fixed text, not the core error")
	var s models.SecretNode
	require.NoError(t, db.First(&s, fx.secretID).Error)
	assert.Equal(t, "pg", s.RotationBackend, "the refused unbind wrote nothing")
}

func TestClassifySecret_RestrictedDowngradeWithoutReadIs403(t *testing.T) {
	h, db, fx := newSecretsHandlerWithDB(t, "en")
	seedOwnerWriteRole(t, db, secretsPlainID, fx.projectID)
	h.coreService.SetClassificationRestrictedRequiresPermission(true)
	require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", fx.secretID).
		Update("classification", "restricted").Error)

	w := secretsDo(h.ClassifySecret, http.MethodPatch, `{"classification":"internal"}`, fx.id(), secretsPlainID)

	assert.Equal(t, http.StatusForbidden, w.Code, "body: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), errAccessDenied)
	var s models.SecretNode
	require.NoError(t, db.First(&s, fx.secretID).Error)
	assert.Equal(t, "restricted", s.Classification, "the refused downgrade wrote nothing")
}
