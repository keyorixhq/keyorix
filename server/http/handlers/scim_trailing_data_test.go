// scim_trailing_data_test.go — regression test for #5638: a SCIM Users/Groups write whose
// body has bytes after its first JSON value is refused (400, RFC 7644 invalidSyntax) and
// applies nothing. Before the fix the handlers decoded with json.Decoder.Decode, which
// stops after the first value, so `{"Operations":[...]}x` deactivated the account.
//
// Not verified: the SCIMToken middleware (the handlers are called directly); bodies cut
// short or malformed inside the first value (other tests); the MFA reset handlers.
package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// scimTrailingState is every stored row a SCIM user/group write can change, as text.
func scimTrailingState(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var out string
	for _, q := range []string{
		"SELECT id, is_active, account_state, display_name, email, username, external_id, deleted_at FROM users ORDER BY id",
		"SELECT id, name, deleted_at FROM groups ORDER BY id",
		"SELECT * FROM user_groups ORDER BY 1, 2",
	} {
		var rows []map[string]any
		require.NoError(t, db.Raw(q).Scan(&rows).Error, q)
		out += fmtRows(rows)
	}
	return out
}

func fmtRows(rows []map[string]any) string {
	var b bytes.Buffer
	for _, r := range rows {
		j, _ := json.Marshal(r) // map keys are marshalled sorted
		b.Write(j)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestSCIMWrites_TrailingDataRefused(t *testing.T) {
	type call func(h *SCIMHandler, w http.ResponseWriter, body []byte)
	post := func(path string, f http.HandlerFunc) call {
		return func(_ *SCIMHandler, w http.ResponseWriter, body []byte) {
			f(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
		}
	}
	byID := func(method string, f func(*SCIMHandler) http.HandlerFunc) call {
		return func(h *SCIMHandler, w http.ResponseWriter, body []byte) {
			f(h)(w, withID(httptest.NewRequest(method, "/scim/v2/x/1", bytes.NewReader(body)), "1"))
		}
	}
	cases := []struct {
		name     string
		do       func(h *SCIMHandler) call
		body     string
		okStatus int
		detail   string // generic refusal text this endpoint already used for an undecodable body
	}{
		{"POST Users", func(h *SCIMHandler) call { return post("/scim/v2/Users", h.CreateUser) },
			`{"userName":"new@corp.example","externalId":"idp-new"}`, http.StatusCreated, "invalid SCIM payload"},
		{"PUT Users", func(*SCIMHandler) call {
			return byID(http.MethodPut, func(h *SCIMHandler) http.HandlerFunc { return h.ReplaceUser })
		},
			`{"userName":"seed@corp.example","displayName":"Renamed","active":true}`, http.StatusOK, "invalid SCIM payload"},
		{"PATCH Users", func(*SCIMHandler) call {
			return byID(http.MethodPatch, func(h *SCIMHandler) http.HandlerFunc { return h.PatchUser })
		},
			`{"Operations":[{"op":"replace","path":"active","value":false}]}`, http.StatusOK, "invalid SCIM patch"},
		{"POST Groups", func(h *SCIMHandler) call { return post("/scim/v2/Groups", h.CreateGroup) },
			`{"displayName":"Ops"}`, http.StatusCreated, "invalid SCIM payload"},
		{"PUT Groups", func(*SCIMHandler) call {
			return byID(http.MethodPut, func(h *SCIMHandler) http.HandlerFunc { return h.ReplaceGroup })
		},
			`{"displayName":"Renamed","members":[]}`, http.StatusOK, "invalid SCIM payload"},
		{"PATCH Groups", func(*SCIMHandler) call {
			return byID(http.MethodPatch, func(h *SCIMHandler) http.HandlerFunc { return h.PatchGroup })
		},
			`{"Operations":[{"op":"replace","path":"displayName","value":"Renamed"}]}`, http.StatusOK, "invalid SCIM patch"},
	}
	seed := func(t *testing.T) (*SCIMHandler, *gorm.DB) {
		h, db := setupSCIMTest(t)
		w := httptest.NewRecorder()
		h.CreateUser(w, httptest.NewRequest(http.MethodPost, "/scim/v2/Users", bytes.NewReader([]byte(`{"userName":"seed@corp.example","externalId":"idp-seed"}`))))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		w = httptest.NewRecorder()
		h.CreateGroup(w, httptest.NewRequest(http.MethodPost, "/scim/v2/Groups", bytes.NewReader([]byte(`{"displayName":"Seed","members":[{"value":"1"}]}`))))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		return h, db
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// control: the clean body (and one with trailing whitespace) is applied
			for _, clean := range []string{c.body, c.body + " \n\t"} {
				h, db := seed(t)
				before := scimTrailingState(t, db)
				w := httptest.NewRecorder()
				c.do(h)(h, w, []byte(clean))
				require.Equal(t, c.okStatus, w.Code, w.Body.String())
				require.NotEqual(t, before, scimTrailingState(t, db), "control: the clean body must change state")
			}
			for _, tail := range []string{"x", "{}", " {", "\x00", `{"Operations":[]}`} {
				h, db := seed(t)
				before := scimTrailingState(t, db)
				w := httptest.NewRecorder()
				c.do(h)(h, w, []byte(c.body+tail))
				require.Equal(t, http.StatusBadRequest, w.Code, "tail %q: %s", tail, w.Body.String())
				got := decodeSCIM(t, w)
				require.Equal(t, "invalidSyntax", got["scimType"], "tail %q", tail)
				require.Equal(t, "400", got["status"])
				require.Equal(t, c.detail, got["detail"])
				require.Equal(t, before, scimTrailingState(t, db), "tail %q: a refused body changed state", tail)
			}
		})
	}
}
