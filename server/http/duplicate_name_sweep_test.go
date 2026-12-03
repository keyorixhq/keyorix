// duplicate_name_sweep_test.go — ERRMAP-DUP-NAME-DEC-1: a create or rename route whose
// unique index is violated answers 409 through the shared classifier (server/errclass),
// never a 5xx. A pilot tester who presses "create" twice must see a conflict, not an
// internal error (POST /rejection-reason-templates and POST /secret-templates/ answered
// 500 on a duplicate name before this).
//
// # What it drives
//
// The real router over the production storage factory (newSVWorld: the unique indexes
// the factory creates are live, which a bare AutoMigrate does not give), SQLite always
// and Postgres when KEYORIX_TEST_PG_DSN is set. Each case is one create or rename route:
//
//   - a create case (twice=true) sends the same request twice: the first must succeed
//     (otherwise the second proves nothing), the second must be 409;
//   - a rename case (twice=false) sets up two live rows and sends the one request that
//     renames the first onto the second's name; it must be 409.
//
// # How a route family joins
//
// One file per family calls registerDupCases from init(), so two PRs adding families
// never edit the same list. A case names its route ("POST /api/v1/...") and builds its
// own state with unique names (w.seq), so the cases share one world per backend.
//
// # What it does not cover
//
// Only the unique-index shapes a client reaches by repeating a request: the race two
// concurrent requests lose (the loser's constraint error) answers through the same
// sentinel but is not driven here. A route that is idempotent by design (a repeat is a
// 200/204 no-op) is not a case; if its second answer is 409 it is one.
package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

// dupReq is one request a case sends.
type dupReq struct {
	method string
	path   string
	body   any
}

// dupCase is one create or rename route.
type dupCase struct {
	// route is "METHOD /api/v1/path" as registered, the case's name and failure label.
	route string
	// twice: send the request twice (create); the first answer must be 2xx and the
	// second 409. False: send it once (rename onto an existing name); it must be 409.
	twice bool
	// setup builds the state the request needs (unique names via w.seq) and returns it.
	setup func(t *testing.T, w *svWorld) dupReq
	// want is the status the duplicate must answer; 0 means 409. A case sets it only for a
	// route whose duplicate refusal is a documented 4xx other than 409 (never a 5xx), and
	// says why next to it.
	want int
}

var dupCases []dupCase

// registerDupCases is called from init() by each family's file.
func registerDupCases(cs ...dupCase) { dupCases = append(dupCases, cs...) }

// dupDriverText is what a client must never see in a 409: the driver's own words.
var dupDriverText = []string{"UNIQUE constraint", "duplicate key", "SQLSTATE", "pq:", "violates unique"}

func dupSend(t *testing.T, w *svWorld, rq dupReq) (int, string) {
	t.Helper()
	var body []byte
	if rq.body != nil {
		var err error
		body, err = json.Marshal(rq.body)
		require.NoError(t, err)
	}
	return awDo(w.a, rq.method, w.tokens["human"], rq.path, body)
}

func dupN(w *svWorld, prefix string) string { return fmt.Sprintf("%s-%d", prefix, w.seq.Add(1)) }

func dupUser(t *testing.T, w *svWorld) uint {
	t.Helper()
	n := dupN(w, "dupuser")
	u, err := w.a.c.CreateUser(context.Background(), &core.CreateUserRequest{Username: n, Email: n + "@x.io", Password: svPassword})
	require.NoError(t, err)
	return u.ID
}

func dupSecretID(t *testing.T, w *svWorld, name string) uint {
	t.Helper()
	return dupCreatedID(t, w, "/api/v1/secrets/", map[string]any{"name": name, "value": "v", "project_id": w.projID, "environment_id": w.envID, "type": "password"})
}

// dupOK sends one request and requires a 2xx (a fixture step); it returns the body.
func dupOK(t *testing.T, w *svWorld, method, path string, body any) string {
	t.Helper()
	code, resp := dupSend(t, w, dupReq{method, path, body})
	require.True(t, code >= 200 && code < 300, "fixture: %s %s: %d %s", method, path, code, resp)
	return resp
}

// dupCreatedID POSTs body to path, requires a 2xx, and returns the new row's id: the
// first "id" found in the answer's data, whether the handler returns the row itself or
// wraps it ({"template": {...}}).
func dupCreatedID(t *testing.T, w *svWorld, path string, body any) uint {
	t.Helper()
	code, resp := dupSend(t, w, dupReq{http.MethodPost, path, body})
	require.True(t, code >= 200 && code < 300, "fixture: POST %s: %d %s", path, code, resp)
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(resp), &env), resp)
	id := dupFindID(env.Data)
	require.NotZero(t, id, "fixture: no id in the answer of POST %s: %s", path, resp)
	return id
}

func dupFindID(raw json.RawMessage) uint {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return 0
	}
	if v, ok := obj["id"]; ok {
		var n uint
		if json.Unmarshal(v, &n) == nil {
			return n
		}
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if n := dupFindID(obj[k]); n != 0 {
			return n
		}
	}
	return 0
}

func TestDuplicateNameRoutesAnswer409(t *testing.T) {
	cases := append([]dupCase(nil), dupCases...)
	sort.Slice(cases, func(i, j int) bool { return cases[i].route < cases[j].route })
	require.NotEmpty(t, cases)
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			w := newSVWorld(t, backend, 1)
			for _, tc := range cases {
				t.Run(tc.route, func(t *testing.T) {
					rq := tc.setup(t, w)
					if tc.twice {
						code, body := dupSend(t, w, rq)
						require.True(t, code >= 200 && code < 300, "fixture: the first %s must succeed, got %d: %s", tc.route, code, body)
					}
					code, body := dupSend(t, w, rq)
					want := tc.want
					if want == 0 {
						want = http.StatusConflict
					}
					assert.Equal(t, want, code, "%s: a duplicate must answer %d, got %d: %s", tc.route, want, code, body)
					assert.Less(t, code, 500, "%s: a duplicate is never a server error: %s", tc.route, body)
					for _, s := range dupDriverText {
						assert.NotContains(t, body, s, "%s: no driver text in the answer", tc.route)
					}
					if code == want && want == http.StatusConflict {
						assert.True(t, strings.Contains(body, `"success":false`) || strings.Contains(body, `"success": false`), "%s: the standard error envelope: %s", tc.route, body)
					}
				})
			}
		})
	}
}
