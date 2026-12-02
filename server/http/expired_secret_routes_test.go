package http

// expired_secret_routes_test.go — ERRMAP-EXPIRED-NOV-1 item 1.
//
// core.ErrSecretExpired used to be in no errclass class, so every route that read a
// secret through core.GetSecret and mapped the error through answerCoreError answered
// 500 for an expired secret (ListSecretShares #4653, ShareSecret #4786, GET by-name).
// This drives every such route over the real router with an expired secret and pins
// the answer, written out here rather than taken from the code under test:
//
//   - a route that has already authorized the read answers the documented
//     409 SecretExpired (openapi SecretReadRefused), like GET /secrets/{id};
//   - a route that reads the secret BEFORE it judges ownership answers 404, exactly
//     what it answers for an absent id, so a caller learns nothing about which ids
//     are expired (errclass.NotFound for core.ErrSecretExpired).
//
// TestExpiredSecretRoutes_HandlersAreCovered derives the handler files that reach
// those core reads from the source, so a new route is a failing test, not a silent 500.

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

type expiredRoute struct {
	name   string
	method string
	// path and body take the secret id ({id}) and name ({name}); {project} and {env} are the
	// project and environment ids.
	path  string
	body  string
	token string // principal label in guardParityWorld.tokens; "" = session
	// want is the answer for the expired secret.
	status int
	code   string // envelope `error`; "" = not asserted
	// sameAsAbsent: the status and error code must equal the ones for an id that does
	// not exist: no state oracle for a caller who is not yet judged.
	sameAsAbsent bool
	// handler is the handlers-package file this row exercises, for the coverage guard.
	handler string
}

const absentSecretID = 987654

func expiredRoutes() []expiredRoute {
	byName := "/api/v1/secrets/by-name?name={name}&project_id={project}&environment_id={env}"
	return []expiredRoute{
		// Authorized first: the documented 409 SecretExpired.
		{name: "GET by id", method: "GET", path: "/api/v1/secrets/{id}",
			status: 409, code: "SecretExpired", handler: "secrets_crud.go"},
		{name: "GET by name, human", method: "GET", path: byName,
			status: 409, code: "SecretExpired", handler: "secrets_crud.go"},
		{name: "GET by name, machine", method: "GET", path: byName, token: "machine",
			status: 409, code: "SecretExpired", handler: "secrets_crud.go"},
		{name: "GET certificate", method: "GET", path: "/api/v1/secrets/{id}/certificate",
			status: 409, code: "SecretExpired", handler: "secret_certificate.go"},

		// Read before ownership is judged: 404, the same as an absent secret.
		{name: "GET secret shares", method: "GET", path: "/api/v1/secrets/{id}/shares",
			status: 404, code: "NotFound", sameAsAbsent: true, handler: "shares_query.go"},
		{name: "POST share, user recipient", method: "POST", path: "/api/v1/secrets/{id}/share",
			body:   `{"recipient_id":2,"permission":"read"}`,
			status: 404, code: "NotFound", sameAsAbsent: true, handler: "shares_crud.go"},
		{name: "POST share, group recipient", method: "POST", path: "/api/v1/secrets/{id}/share",
			body:   `{"recipient_id":10,"is_group":true,"permission":"read"}`,
			status: 404, code: "NotFound", sameAsAbsent: true, handler: "shares_crud.go"},
		{name: "POST copy", method: "POST", path: "/api/v1/secrets/{id}/copy",
			body:   `{"environment_id":{env},"name":"copy-of-it"}`,
			status: 404, code: "NotFound", sameAsAbsent: true, handler: "secrets_copy.go"},
		{name: "POST secret access request", method: "POST", path: "/api/v1/secret-access-requests",
			body:   `{"secret_id":{id},"reason":"because","permission":"read"}`,
			status: 404, code: "NotFound", sameAsAbsent: true, handler: "secret_access_requests.go"},
		{name: "DELETE folder node", method: "DELETE", path: "/api/v1/folders/{id}",
			status: 404, code: "NotFound", sameAsAbsent: true, handler: "folders_handler.go"},
	}
}

type expiredAnswer struct {
	status  int
	code    string
	message string
}

func (w *guardParityWorld) callExpiredRoute(t *testing.T, rt expiredRoute, id uint, name string) expiredAnswer {
	t.Helper()
	token := w.tokens["session"]
	if rt.token != "" {
		token = w.tokens[rt.token]
	}
	fill := strings.NewReplacer("{id}", fmt.Sprint(id), "{name}", name,
		"{project}", fmt.Sprint(w.projID), "{env}", fmt.Sprint(w.envID))
	path := fill.Replace(rt.path)
	var body *strings.Reader
	if rt.body != "" {
		body = strings.NewReader(fill.Replace(rt.body))
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(rt.method, path, body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, req)
	var env struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return expiredAnswer{status: rec.Code, code: env.Error, message: env.Message}
}

// TestExpiredSecretRoutes_AnswerTheirStatus: red on main for GET by-name (500).
func TestExpiredSecretRoutes_AnswerTheirStatus(t *testing.T) {
	w := buildGuardParityWorld(t)
	n := 0
	newSecret := func(expired bool) *models.SecretNode {
		n++
		sec := &models.SecretNode{Name: fmt.Sprintf("expired-route-%d", n), IsSecret: true, ProjectID: w.projID,
			EnvironmentID: w.envID, OwnerID: w.adminID, Type: "static", Status: "active"}
		require.NoError(t, w.db.Create(sec).Error)
		if expired {
			expireRow(t, w, sec, nil)
		}
		return sec
	}
	for _, rt := range expiredRoutes() {
		t.Run(rt.name, func(t *testing.T) {
			sec := newSecret(true)
			got := w.callExpiredRoute(t, rt, sec.ID, sec.Name)
			assert.Equal(t, rt.status, got.status, "%s %s: %+v", rt.method, rt.path, got)
			if rt.code != "" {
				assert.Equal(t, rt.code, got.code)
			}
			if rt.sameAsAbsent {
				absent := w.callExpiredRoute(t, rt, absentSecretID, "no-such-secret")
				// Status and code only: an absent id is refused by the router's scoped gate
				// ("Resource not found") before the handler runs, an expired one by the
				// handler ("Secret not found"), so the message text differs by design.
				assert.Equal(t, absent.status, got.status, "an expired secret must answer as an absent one")
				assert.Equal(t, absent.code, got.code, "an expired secret must answer as an absent one")
			}
		})
	}
}

// handlerCoreReads are the core calls through which a handler can receive
// core.ErrSecretExpired: the unguarded and permission-checked secret reads and the
// operations that read the secret first (share, copy).
var handlerCoreReads = regexp.MustCompile(`coreService\.(GetSecret|GetSecretByName|GetSecretByNameWithPermissionCheck|GetSecretWithPermissionCheck|GetSecretForRead|GetSecretForValueRead|ShareSecret|ShareSecretWithGroup|ListSecretShares|ListSecretSharesWithPermissionCheck|CopySecret|BulkDeleteSecrets|InspectCertificate)\(`)

// expiredExemptHandlers are handler files that reach those reads without a row in
// expiredRoutes, each with the reason.
var expiredExemptHandlers = map[string]string{
	"secrets_versions.go":    "version list/diff: the permission-checked version list does not judge expiry, and the GetSecret after it is a best-effort audit prefetch whose error is ignored (200 for an expired secret)",
	"secrets_bulk_delete.go": "per-item result: an expired secret is reported as a failed item (\"secret not found\") in a 200, never an error status",
}

// TestExpiredSecretRoutes_HandlersAreCovered keeps the table honest: every handler
// file that calls one of those core reads has a row above or a reasoned exemption.
func TestExpiredSecretRoutes_HandlersAreCovered(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("handlers", "*.go"))
	require.NoError(t, err)
	reaching := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		if handlerCoreReads.Match(src) {
			reaching[filepath.Base(f)] = true
		}
	}
	covered := map[string]bool{}
	for _, rt := range expiredRoutes() {
		covered[rt.handler] = true
	}
	var missing, stale []string
	for f := range reaching {
		if !covered[f] && expiredExemptHandlers[f] == "" {
			missing = append(missing, f)
		}
	}
	for f := range covered {
		if !reaching[f] {
			// A row whose handler no longer reads a secret through core is fine only if
			// the route still exists; flag it so the table is reviewed.
			stale = append(stale, f)
		}
	}
	for f := range expiredExemptHandlers {
		if !reaching[f] {
			stale = append(stale, f+" (exempt)")
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	assert.Empty(t, missing, "handler files that read a secret through core without an expiredRoutes row or an exemption (add the route: an expired secret must not answer 500)")
	assert.Empty(t, stale, "expiredRoutes/exemption entries whose handler no longer reaches those core reads")
}
