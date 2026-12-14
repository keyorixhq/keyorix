package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A TOTP step boundary falls between generating a code and core verifying it, for
// every code of the fixture (three enrolments) and of the flow below. The fixture
// clock jumps past the next boundary on the first reading after each code is
// generated, so the codes cross it deterministically instead of once in ~30 runs.
func TestContractMFAReset_StepBoundaryBetweenGenerateAndSubmit(t *testing.T) {
	clock := &mfaStepClock{now: time.Now(), crossOnRead: true}
	w := newMFAResetHandlerWorldAt(t, clock)
	require.GreaterOrEqual(t, clock.crossings, 3, "each enrolment must have crossed a step boundary")

	uh, err := NewUserHandler(w.cs)
	require.NoError(t, err)
	old := defaultUserHandler
	t.Cleanup(func() { defaultUserHandler = old })
	defaultUserHandler = uh

	rec := w.call(t, w.a, RequestMFAReset, http.MethodPost, "/api/v1/mfa-reset-requests", "",
		fmt.Sprintf(`{"user":"target","reason":"lost phone","verified_by":"video","code":%q}`, w.code(t, w.a.ID)))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created struct {
		Data struct {
			Request struct {
				ID uint `json:"id"`
			} `json:"request"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	id := strconv.FormatUint(uint64(created.Data.Request.ID), 10)

	rec = w.call(t, w.b, ApproveMFAReset, http.MethodPost, "/api/v1/mfa-reset-requests/"+id+"/approve", id,
		fmt.Sprintf(`{"code":%q}`, w.code(t, w.b.ID)))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
