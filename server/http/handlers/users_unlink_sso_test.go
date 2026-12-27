package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// INFOSEC-SSO-BINDING-1: POST /api/v1/users/{id}/unlink-sso.

func unlinkSSOCall(uh *UserHandler, id string) *httptest.ResponseRecorder {
	req := withChiParam(withUserCtx(httptest.NewRequest(http.MethodPost, "/api/v1/users/"+id+"/unlink-sso", nil)), "id", id)
	w := httptest.NewRecorder()
	uh.UnlinkUserSSO(w, req)
	return w
}

func TestUnlinkUserSSO_RemovesOwnerKeepsSCIMExternalIDAndAudits(t *testing.T) {
	uh, cs, db := freshUserHandlerS12(t)
	id := newReissueTarget(t, cs, "unlink-ok")
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", id).
		Updates(map[string]any{"sso_provider": "okta", "sso_subject": "sub-1", "external_id": "00u-scim"}).Error)

	w := unlinkSSOCall(uh, strconv.FormatUint(uint64(id), 10))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var u models.User
	require.NoError(t, db.First(&u, id).Error)
	assert.Empty(t, u.SSOProvider)
	assert.Empty(t, u.SSOSubject)
	assert.Equal(t, "00u-scim", u.ExternalID, "the SCIM externalId is kept")

	var rows []models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", core.EventSSOUnlinked).Find(&rows).Error)
	require.Len(t, rows, 1)
	require.NotNil(t, rows[0].UserID)
	assert.EqualValues(t, 1, *rows[0].UserID, "the administrator is the actor")
	assert.NotContains(t, rows[0].Description, "sub-1", "the subject is never in the audit row")
}

func TestUnlinkUserSSO_NoIdentityIs409(t *testing.T) {
	uh, cs, db := freshUserHandlerS12(t)
	id := newReissueTarget(t, cs, "unlink-none")
	w := unlinkSSOCall(uh, strconv.FormatUint(uint64(id), 10))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	var body struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Equal(t, core.ErrNoSSOIdentity.Error(), body.Message)
	var n int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", core.EventSSOUnlinked).Count(&n).Error)
	assert.Zero(t, n)
}

func TestUnlinkUserSSO_NotFoundBadIDAndUnauthenticated(t *testing.T) {
	uh, _, _ := freshUserHandlerS12(t)
	assert.Equal(t, http.StatusNotFound, unlinkSSOCall(uh, "9999").Code)
	assert.Equal(t, http.StatusBadRequest, unlinkSSOCall(uh, "abc").Code)

	req := withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/users/2/unlink-sso", nil), "id", "2")
	w := httptest.NewRecorder()
	uh.UnlinkUserSSO(w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestUnlinkUserSSO_AuditOutage_503NothingChanged(t *testing.T) {
	_, cs, db := freshUserHandlerS12(t)
	id := newReissueTarget(t, cs, "unlink-audit")
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", id).
		Updates(map[string]any{"sso_provider": "okta", "sso_subject": "sub-2"}).Error)

	// The unlink writes no audit row before its own transaction, so the first
	// append is the transaction's auth.sso_unlinked row.
	faulty := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), &faultstorage.FaultSpec{
		Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New("injected: audit log refused the row"),
	})
	fuh, err := NewUserHandler(core.NewKeyorixCore(faulty))
	require.NoError(t, err)

	w := unlinkSSOCall(fuh, strconv.FormatUint(uint64(id), 10))
	require.True(t, faulty.Fired(), "the unlink's audit write was never reached")
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())

	var u models.User
	require.NoError(t, db.First(&u, id).Error)
	assert.Equal(t, "okta", u.SSOProvider, "the owner was removed although its audit row was refused")
	assert.Equal(t, "sub-2", u.SSOSubject)
}
