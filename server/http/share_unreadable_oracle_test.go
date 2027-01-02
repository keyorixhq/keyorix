// share_unreadable_oracle_test.go — OWNERSHIP-ORACLE-SHARE-1, found by the matrix in
// share_acl_oracle_test.go: POST /api/v1/secrets/{id}/share answered a caller with
// secrets.write but NO secrets.read in the project (it cannot see the project's
// secrets) "Only the secret's owner can share it" for an existing secret and
// "Insufficient permissions" for a missing one, so it could enumerate secret IDs.
package http

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A caller that cannot read the secret gets the answer a missing secret gets.
func TestShareSecret_UnreadableCallerCannotProbeSecretIDs(t *testing.T) {
	forEachOracleBackend(t, func(t *testing.T, f *oracleFixture) {
		alice := f.d.aliceID
		requireSameAnswer(t, map[string]oracleAnswer{
			"missing":             f.shareProbe(t, f.blindTok, oracleMissingID, alice),
			"exists, in P":        f.shareProbe(t, f.blindTok, f.olgaP, alice),
			"exists, in payments": f.shareProbe(t, f.blindTok, f.pavelPay, alice),
		})
		// The refusal is the route gate's own body, not a handler-made lookalike.
		got := f.shareProbe(t, f.blindTok, f.olgaP, alice)
		assert.Equal(t, http.StatusForbidden, got.code)
		assert.JSONEq(t, `{"code":403,"error":"Forbidden","message":"Insufficient permissions"}`, got.body)
	})
}
