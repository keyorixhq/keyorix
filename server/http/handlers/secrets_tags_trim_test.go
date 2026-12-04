package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSetTags_PaddingTrimmedControlCharacterRefused_5066 drives PUT /secrets/{id}/tags
// through the handler: a tab or CRLF around a tag is padding (200, stored trimmed);
// a control character inside the value is refused with 400 and the value is not echoed.
func TestSetTags_PaddingTrimmedControlCharacterRefused_5066(t *testing.T) {
	cases := []struct {
		name     string
		tag      string
		wantCode int
		wantTags []string
	}{
		{name: "trailing tab", tag: "prod\t", wantCode: http.StatusOK, wantTags: []string{"prod"}},
		{name: "trailing CRLF", tag: "prod\r\n", wantCode: http.StatusOK, wantTags: []string{"prod"}},
		{name: "inner tab", tag: "pr\tod", wantCode: http.StatusBadRequest},
		{name: "NUL", tag: "prod\x00", wantCode: http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, id := freshSecretHandlerS14(t)
			body, err := json.Marshal(map[string][]string{"tags": {tc.tag}})
			require.NoError(t, err)
			req := withUserCtxS14(withChiParamS14(
				httptest.NewRequest(http.MethodPut, "/api/v1/secrets/1/tags", bytes.NewReader(body)),
				"id", strconv.Itoa(int(id)),
			))
			w := httptest.NewRecorder()
			h.SetTags(w, req)
			require.Equal(t, tc.wantCode, w.Code, w.Body.String())
			if tc.wantTags == nil {
				return
			}
			var resp struct {
				Data struct {
					Tags []string `json:"tags"`
				} `json:"data"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, tc.wantTags, resp.Data.Tags)
		})
	}
}
