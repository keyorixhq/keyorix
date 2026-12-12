package k8ssync

// byname_shim_test.go: many older tests describe the server's secrets with the
// LIST body (`{"data":{"secrets":[{"ID":…,"Name":…,"project_id":…,"environment_id":…}]}}`).
// The fetcher now asks GET /api/v1/secrets/by-name, so those tests serve the same
// description through byNameFromList: the first entry named by the request's name
// query parameter, in the by-name wire shape (lowercase id/name, as
// SecretNodeWire), or 404 when none is. The entry's own scope fields are passed
// through untouched (absent stays absent, null stays null) so the scope tests keep
// their meaning; this is a test shim, NOT a model of the server's filtering.

import (
	"encoding/json"
	"net/http"
	"strings"
)

const byNamePath = "/api/v1/secrets/by-name"

func byNameFromList(r *http.Request, listJSON string) (status int, body string) {
	var l struct {
		Data struct {
			Secrets []map[string]json.RawMessage `json:"secrets"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(listJSON), &l) != nil {
		// Not a list body (a test serving garbage or an error body): pass it through.
		return http.StatusOK, listJSON
	}
	want := r.URL.Query().Get("name")
	for _, e := range l.Data.Secrets {
		var n string
		_ = json.Unmarshal(e["Name"], &n)
		if n != want {
			continue
		}
		out := map[string]json.RawMessage{}
		for from, to := range map[string]string{"ID": "id", "Name": "name", "project_id": "project_id", "environment_id": "environment_id"} {
			if v, ok := e[from]; ok {
				out[to] = v
			}
		}
		b, _ := json.Marshal(map[string]any{"data": out})
		return http.StatusOK, string(b)
	}
	return http.StatusNotFound, `{"error":"NotFound","message":"Secret not found","code":404}`
}

// isByName reports whether r is the by-name lookup.
func isByName(r *http.Request) bool { return strings.TrimRight(r.URL.Path, "/") == byNamePath }

// serveByNameFromList answers the by-name request from a list body.
func serveByNameFromList(w http.ResponseWriter, r *http.Request, listJSON string) {
	st, b := byNameFromList(r, listJSON)
	w.WriteHeader(st)
	_, _ = w.Write([]byte(b))
}

// Bodies a 404 can carry. goneNotFoundBody is what the server answers for a secret that
// does not exist for the caller (details.reason is the stable marker the fetcher
// requires before it reads a 404 as "the secret is gone"); routerNotFoundBody is the
// router's generic 404 for a path it has no route for (an older server, a proxy that
// answers its own 404 in the API's shape).
const (
	goneNotFoundBody   = `{"success":false,"error":"NotFound","message":"Secret not found","code":404,"details":{"reason":"secret_not_found"}}`
	routerNotFoundBody = `{"success":false,"error":"NotFound","message":"not found","code":404}`
)

// writeSecretGone404 answers the 404 a server sends for a secret that does not exist.
func writeSecretGone404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(goneNotFoundBody))
}
