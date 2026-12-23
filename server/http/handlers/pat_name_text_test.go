package handlers

// POST /auth/tokens refuses a token name that holds a control character or a
// bidirectional formatting character: 400 with the same generic text as the other
// names, never repeating the name, and no token row is written. (Invalid UTF-8 cannot
// arrive through a JSON body: the decoder turns it into U+FFFD, so that class is
// covered at the core boundary, TestNameText_CreateOwnPATRefusesUnsafeNames.)

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreatePAT_UnsafeNameIs400(t *testing.T) {
	for label, name := range map[string]string{
		"control": "ci\x1b[2Jtoken",
		"bidi":    "ci" + string(rune(0x202e)) + "txt.exe", // right-to-left override
	} {
		t.Run(label, func(t *testing.T) {
			c := freshCoreS12WithCredentialOwners(t, 1)
			h := NewPATHandler(c)
			body, err := json.Marshal(map[string]any{"name": name})
			require.NoError(t, err)
			req := withUserCtx(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.CreatePAT(w, req)
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "token name must not contain control characters, bidirectional formatting characters or invalid UTF-8")
			assert.NotContains(t, w.Body.String(), "kx_pat_", "no token is shown")

			pats, err := c.Storage().ListPersonalAccessTokensByUser(context.Background(), 1)
			require.NoError(t, err)
			assert.Empty(t, pats, "a refused name must not write a token row")
		})
	}
}
