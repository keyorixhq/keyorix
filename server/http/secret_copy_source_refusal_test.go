package http

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// N2 (AUDIT-FAILCLOSED-FOLLOWUPS-NOV-1): a copy whose source cannot be read because
// of a refusal answers a client status, never 500. The state refusals answer what the
// plain value read answers (TestSecretValueReadRefusals_MapToClientErrorsOnEveryRoute).
// An expired source is the one divergence: core folds it into not-found on purpose
// (CopySecret resolves the source before authorization), so it is 404 here and 409 on
// the plain read.
func TestCopySecret_SourceReadRefusal_IsNeverInternalError(t *testing.T) {
	for _, tc := range refusalCases() {
		t.Run(tc.name, func(t *testing.T) {
			w := newCopyGateWorld(t, func(*core.KeyorixCore) {})
			tc.apply(t, &guardParityWorld{db: w.db}, &models.SecretNode{ID: w.srcID})

			want, wantCode := tc.restStatus, tc.code
			if tc.sentinel == core.ErrSecretExpired {
				want, wantCode = http.StatusNotFound, "NotFound"
			}
			code, body := w.copy(t, "reader")
			assert.NotEqual(t, http.StatusInternalServerError, code, body)
			assert.Equal(t, want, code, body)
			assert.Contains(t, body, wantCode)
			assert.NotContains(t, body, "COPY-GATE-PLAINTEXT-5d1")
		})
	}
}
