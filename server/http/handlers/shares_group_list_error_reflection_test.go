package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestListGroupShares_StoragePermissionErrorIsNotReflected (HANDLER-ERRTEXT-MATCH-1):
// both group-share listings answered 403 with the raw error text whenever it contained
// "permission" or "not authorized". core wraps a storage failure with %w, so a driver
// error such as Postgres' "permission denied for table ..." reached the client verbatim
// (and as a 403 that blames the caller). Only core's permission refusal is a 403.
func TestListGroupShares_StoragePermissionErrorIsNotReflected(t *testing.T) {
	const detail = "pq: permission denied for table share_records (driver-detail-5be1)"
	for name, call := range map[string]func(*ShareHandler, http.ResponseWriter, *http.Request){
		"ListGroupShares":        (*ShareHandler).ListGroupShares,
		"ListGroupSharedSecrets": (*ShareHandler).ListGroupSharedSecrets,
	} {
		t.Run(name, func(t *testing.T) {
			fw := newFoldWorld(t)
			h, err := NewShareHandler(fw.cs)
			require.NoError(t, err)
			fw.faulty.Arm(&faultstorage.FaultSpec{Method: "ListSharesByGroup", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New(detail)})
			defer fw.faulty.Arm(nil)
			w := httptest.NewRecorder()
			call(h, w, suReq(http.MethodGet, "", map[string]string{"id": "7"}))
			require.True(t, fw.faulty.Fired(), "the storage fault must fire")
			assert.NotContains(t, w.Body.String(), "driver-detail-5be1", "the storage error's text reached the client")
			assert.NotEqual(t, http.StatusForbidden, w.Code, "a storage failure is not a permission refusal")
		})
	}
}
