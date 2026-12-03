package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

// #4963: a withheld credential committed, so its 503 must not say "nothing was
// changed"; it tells the admin to issue a new one. Any other outage keeps the
// generic sentence.
func TestSendAuditUnavailable_WithheldCredentialSaysReissue(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"withheld credential", fmt.Errorf("%w: %w", core.ErrCredentialDisplayUnrecorded, core.ErrMutationAuditUnavailable), core.CredentialDisplayUnrecordedMessage},
		{"plain outage", fmt.Errorf("wrap: %w", core.ErrMutationAuditUnavailable), core.MutationAuditUnavailableMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			require.True(t, sendAuditUnavailable(w, tc.err))
			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			var body struct {
				Error   string `json:"error"`
				Message string `json:"message"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, auditUnavailableCode, body.Error)
			assert.Equal(t, tc.want, body.Message)
		})
	}
}

// #4718: a verified credential whose grant's audit row was refused comes back as
// ErrLoginPostVerdict wrapping the sentinel. It must read like a wrong credential,
// so sendAuditUnavailable leaves it to the handler's post-verdict branch.
func TestSendAuditUnavailable_PostVerdictDenialIsNotA503(t *testing.T) {
	err := fmt.Errorf("%w: failed to record MFA step-up: %w", core.ErrLoginPostVerdict, core.ErrMutationAuditUnavailable)
	w := httptest.NewRecorder()
	require.False(t, sendAuditUnavailable(w, err))
	assert.Equal(t, http.StatusOK, w.Code, "nothing was written")
}
