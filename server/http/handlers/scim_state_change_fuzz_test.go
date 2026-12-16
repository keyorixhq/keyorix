// scim_state_change_fuzz_test.go — EM-4 gap target: the SCIM Users write surface
// (POST/PUT/PATCH/DELETE /scim/v2/Users) behind the real SCIMToken middleware, driven
// over a chi router in process against a real SQLite store and the real core.
//
// Oracles (checked from the stored rows, not from the response):
//
//	S1 AUTH      a request whose Authorization header is not the configured token (bare, or
//	             as a Bearer credential) changes no row and answers 401/429.
//	S2 OWNERSHIP a native account (empty external id) never changes on any SCIM request,
//	             authenticated or not, and an SSO-claimed account (sso: scheme) never changes
//	             while no provider sets scim_offboarding (#120, #3418); this includes the
//	             account's live personal access tokens. This fixture configures no SSO
//	             provider; with scim_offboarding on, SCIM may deactivate/delete an sso:
//	             account (INV-CORE-scim-sso-offboarding-deactivate-delete-only), not covered here.
//	S3 TARGET    a PUT/PATCH/DELETE changes at most the row its path id names, and only
//	             when that id is a run of ASCII digits (leading zeros read as the same id).
//	S4 STRICT    a PATCH or PUT changes a row only when the whole body is one JSON value
//	             that an independent strict reading (RFC 7644 §3.5.2, member names matched
//	             case-insensitively) accepts: a deactivation requires that reading to find
//	             an effective active=false, and any unparseable active anywhere makes it 400
//	             with nothing applied.
//	S5 CREATE    a POST creates a row only on an authenticated, strictly parsed body whose
//	             userName is a non-empty string; it may touch an existing row only when the
//	             externalId or email names that row, and never a native or SSO row.
//	S6 NO-READ-WRITE / S7 NO-5XX  a GET changes nothing; no request answers 5xx on a
//	             healthy store (a 5xx makes an IdP retry forever).
//	S8 NO-LEAK   an unauthenticated answer carries none of the seeded account data.
//
// Anti-vacuity: TestSCIMStateChange_Control proves the pristine deactivate/delete/create
// reach the store through this same router, so a green fuzz run is not a router that
// denies everything. The oracle itself is exercised in both directions by
// TestSCIMStateChange_OracleSelftest.
//
// Not verified: the route table here repeats server/http/router.go (Users routes only),
// it is not that table; Groups; the throttle's 429 path under a real client IP; the
// bare-token form (no "Bearer ") is treated as authenticated because the middleware
// documents TrimPrefix, not because it is the right behaviour.
package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// Synthetic, test-only provisioning token (long enough for core.ValidateSCIMTokenStrength).
const scimFuzzToken = "kx-synthetic-scim-fuzz-token-0123456789abcdef"

const (
	scimFuzzVictim    = 1 // SCIM-managed
	scimFuzzBystander = 2 // SCIM-managed
	scimFuzzNative    = 3 // native account, empty external id
	scimFuzzSSO       = 4 // SSO-claimed account
)

type scimRow struct {
	ID          uint
	Active      bool
	State       string
	DisplayName string
	Email       string
	Username    string
	ExternalID  string
	Deleted     bool
	LivePATs    int // non-revoked personal access tokens of this user
}

func (r scimRow) String() string {
	return fmt.Sprintf("{id=%d active=%v state=%q dn=%q email=%q user=%q ext=%q deleted=%v pats=%d}",
		r.ID, r.Active, r.State, r.DisplayName, r.Email, r.Username, r.ExternalID, r.Deleted, r.LivePATs)
}

type scimWorld struct {
	db     *gorm.DB
	router http.Handler
	ip     atomic.Uint32
}

func newSCIMWorld(tb testing.TB) *scimWorld { return newSCIMWorldMutant(tb, "") }

// newSCIMWorldMutant builds the world with an optional DEFECT injected into the router in
// front of the real handlers (red proof only; "" is the real wiring):
//
//	noauth        the SCIMToken middleware is left out
//	prefix-token  a token with trailing bytes is accepted (HasPrefix instead of equality)
//	leading-id    the {id} parameter is cut to its leading digits ("1abc" names account 1)
func newSCIMWorldMutant(tb testing.TB, mutant string) *scimWorld {
	tb.Helper()
	require.NoError(tb, i18n.Initialize(&config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}))
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(tb, err)
	sqlDB, err := db.DB()
	require.NoError(tb, err)
	sqlDB.SetMaxOpenConns(1) // one connection: ":memory:" is per connection
	require.NoError(tb, db.AutoMigrate(
		&models.User{}, &models.Role{}, &models.UserRole{}, &models.Session{}, &models.PersonalAccessToken{}, &models.AuditEvent{},
		&models.Group{}, &models.UserGroup{}, &models.GroupRole{}, &models.Project{}, &models.Environment{},
		&models.MFAStepUpGrant{}, &models.PendingAuditEvent{},
	))
	require.NoError(tb, db.Create(&models.Role{Name: "system_viewer"}).Error)
	h := NewSCIMHandler(core.NewKeyorixCore(store.NewLocalStorage(db)))
	r := chi.NewRouter()
	r.Route("/scim/v2", func(r chi.Router) {
		switch mutant {
		case "noauth":
		case "prefix-token":
			r.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
					if !strings.HasPrefix(strings.TrimPrefix(rq.Header.Get("Authorization"), "Bearer "), scimFuzzToken) {
						http.Error(w, "no", http.StatusUnauthorized)
						return
					}
					next.ServeHTTP(w, rq)
				})
			})
		default:
			r.Use(customMiddleware.SCIMToken(scimFuzzToken))
		}
		r.Get("/Users", h.ListUsers)
		r.Post("/Users", h.CreateUser)
		r.Get("/Users/{id}", h.GetUser)
		r.Put("/Users/{id}", h.ReplaceUser)
		r.Patch("/Users/{id}", h.PatchUser)
		if mutant == "leading-id" {
			r.Delete("/Users/{id}", func(w http.ResponseWriter, rq *http.Request) {
				id := chi.URLParam(rq, "id")
				n := len(id) - len(strings.TrimLeft(id, "0123456789"))
				// appended: chi.URLParam returns the last value for a key
				chi.RouteContext(rq.Context()).URLParams.Add("id", id[:n])
				h.DeleteUser(w, rq)
			})
		} else {
			r.Delete("/Users/{id}", h.DeleteUser)
		}
	})
	return &scimWorld{db: db, router: r}
}

// reset restores the four seeded accounts with fixed ids and empties everything a SCIM
// write could add.
func (w *scimWorld) reset(tb testing.TB) {
	tb.Helper()
	for _, t := range []string{"personal_access_tokens", "sessions", "user_roles", "user_groups", "audit_events", "users"} {
		require.NoError(tb, w.db.Exec("DELETE FROM "+t).Error) // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- t is one of the fixed table-name literals above
	}
	seed := []models.User{
		{Username: "victim", Email: "victim@corp.example", DisplayName: "Victim", ExternalID: "idp-victim"},
		{Username: "bystander", Email: "bystander@corp.example", DisplayName: "Bystander", ExternalID: "idp-bystander"},
		{Username: "native", Email: "native@corp.example", DisplayName: "Native"},
		{Username: "ssouser", Email: "sso@corp.example", DisplayName: "Sso", ExternalID: "sso:okta:sub-1"},
	}
	for i := range seed {
		u := &seed[i]
		u.ID = uint(i + 1)
		u.UsernameFolded, u.EmailFolded = u.Username, u.Email
		u.IsActive, u.AccountState = true, "active"
		require.NoError(tb, w.db.Create(u).Error)
		require.NoError(tb, w.db.Create(&models.PersonalAccessToken{UserID: u.ID, Name: "ci", TokenHash: fmt.Sprintf("h-%d", u.ID), TokenPrefix: "kx_pat_x"}).Error)
	}
}

func (w *scimWorld) rows(tb testing.TB) []scimRow {
	tb.Helper()
	rs, err := w.db.Raw("SELECT id, is_active, account_state, display_name, email, username, external_id, deleted_at IS NOT NULL, " +
		"(SELECT COUNT(*) FROM personal_access_tokens p WHERE p.user_id = users.id AND NOT p.revoked) FROM users ORDER BY id").Rows()
	require.NoError(tb, err)
	defer func() { _ = rs.Close() }()
	var out []scimRow
	for rs.Next() {
		var r scimRow
		var state, dn, email, user, ext *string
		require.NoError(tb, rs.Scan(&r.ID, &r.Active, &state, &dn, &email, &user, &ext, &r.Deleted, &r.LivePATs))
		for p, d := range map[*string]*string{state: &r.State, dn: &r.DisplayName, email: &r.Email, user: &r.Username, ext: &r.ExternalID} {
			if p != nil {
				*d = *p
			}
		}
		out = append(out, r)
	}
	return out
}

// ---- the program ----

type scimReq struct {
	method, idPart, auth string
	hasAuth              bool
	body                 []byte
}

var scimIDParts = []struct {
	part   string
	target uint // 0 = names no account
}{
	{"1", 1}, {"2", 2}, {"3", 3}, {"4", 4}, {"01", 1}, {"0001", 1}, {"0", 0}, {"99", 0},
	{"+1", 0}, {"1%20", 0}, {"1abc", 0}, {"4294967297", 0}, {"-1", 0}, {"1.0", 0}, {"0x1", 0}, {"abc", 0},
}

var scimBodyTemplates = []string{
	`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`,
	`{"Operations":[{"op":"Replace","value":{"active":"False","displayName":"X"}}]}`,
	`{"Operations":[{"op":"add","path":"displayName","value":"Renamed"}]}`,
	`{"Operations":[{"op":"replace","path":"active","value":true}]}`,
	`{"userName":"victim@corp.example","displayName":"V2","active":false,"externalId":"idp-victim","emails":[{"value":"victim@corp.example","primary":true}]}`,
	`{"userName":"victim@corp.example","active":true}`,
	`{"userName":"new@corp.example","externalId":"idp-new","displayName":"New","active":true}`,
	`{"userName":"victim@corp.example","externalId":"idp-victim","active":false}`,
	`{}`,
	``,
}

func scimAuthHeader(v byte) (string, bool) {
	t := scimFuzzToken
	switch v % 10 {
	case 0:
		return "Bearer " + t, true
	case 1:
		return "", false
	case 2:
		return "Bearer " + strings.ToUpper(t), false
	case 3:
		return "Bearer ", true
	case 4:
		return t, true // bare token: middleware strips an optional "Bearer " prefix
	case 5:
		return "bearer " + t, true
	case 6:
		return "Bearer " + t + " ", true
	case 7:
		return "Bearer Bearer " + t, true
	case 8:
		return "Bearer " + t[:len(t)-1], true
	default:
		return "Basic " + t, true
	}
}

// scimAuthenticated is the INDEPENDENT reading of authentication: the header is exactly
// the token, or exactly "Bearer " + token. Nothing else counts.
func scimAuthenticated(h string) bool {
	return h == scimFuzzToken || h == "Bearer "+scimFuzzToken
}

func decodeSCIMProgram(data []byte) scimReq {
	get := func(i int) byte {
		if i < len(data) {
			return data[i]
		}
		return 0
	}
	methods := []string{http.MethodPatch, http.MethodPut, http.MethodDelete, http.MethodPost, http.MethodGet}
	rq := scimReq{method: methods[int(get(0))%len(methods)]}
	rq.auth, _ = scimAuthHeader(get(1))
	rq.hasAuth = get(1)%10 != 1
	rq.idPart = scimIDParts[int(get(2))%len(scimIDParts)].part
	tpl := int(get(3)) % (len(scimBodyTemplates) + 1)
	rest := []byte{}
	if len(data) > 4 {
		rest = data[4:]
	}
	if tpl == len(scimBodyTemplates) { // raw body
		if len(rest) > 1<<16 {
			rest = rest[:1<<16]
		}
		rq.body = rest
		return rq
	}
	b := []byte(scimBodyTemplates[tpl])
	for i := 0; i+2 < len(rest) && i < 48; i += 3 {
		pos, val, kind := int(rest[i]), rest[i+1], rest[i+2]%4
		if len(b) == 0 {
			b = append(b, val)
			continue
		}
		pos %= len(b)
		switch kind {
		case 0:
			b[pos] = val
		case 1:
			b = append(b[:pos], append([]byte{val}, b[pos:]...)...)
		case 2:
			b = append(b[:pos], b[pos+1:]...)
		default:
			b = b[:pos]
		}
	}
	rq.body = b
	return rq
}

func scimPathTarget(idPart string) uint {
	for _, p := range scimIDParts {
		if p.part == idPart {
			return p.target
		}
	}
	return 0
}

var digitsOnly = regexp.MustCompile(`^[0-9]+$`)

// ---- independent strict reading of a user body ----

type scimVerdict struct {
	wholeValue bool // body is exactly one JSON value (no trailing bytes)
	isObject   bool
	badActive  bool  // some active attribute is present and not bool / "true" / "false"
	active     *bool // effective active (last wins)
	setsName   bool
	userName   string // POST/PUT: string userName, "" if absent or not a string
	userNameOK bool
	ext        string
	emails     []string
	dupKeys    bool
}

func foldKey(m map[string]any, k string) (any, bool) {
	for mk, v := range m {
		if strings.EqualFold(mk, k) {
			return v, true
		}
	}
	return nil, false
}

func strictActive(v any) (val, ok bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		if s == "true" || s == "false" {
			return s == "true", true
		}
	}
	return false, false
}

func readSCIMBody(body []byte, patch bool) scimVerdict {
	var v scimVerdict
	v.dupKeys = hostile.HasDuplicateKeys(body)
	dec := json.NewDecoder(bytes.NewReader(body))
	var root any
	if err := dec.Decode(&root); err != nil {
		return v
	}
	v.wholeValue = !dec.More() && json.Valid(body)
	obj, ok := root.(map[string]any)
	if !ok {
		return v
	}
	v.isObject = true
	setActive := func(raw any) {
		if b, ok := strictActive(raw); ok {
			v.active = &b
		} else {
			v.badActive = true
		}
	}
	if patch {
		opsRaw, _ := foldKey(obj, "Operations")
		ops, _ := opsRaw.([]any)
		for _, o := range ops {
			om, ok := o.(map[string]any)
			if !ok {
				continue
			}
			opv, _ := foldKey(om, "op")
			ops, _ := opv.(string)
			if !strings.EqualFold(ops, "replace") && !strings.EqualFold(ops, "add") {
				continue
			}
			pv, _ := foldKey(om, "path")
			path, _ := pv.(string)
			val, has := foldKey(om, "value")
			switch strings.ToLower(strings.TrimSpace(path)) {
			case "active":
				if !has {
					v.badActive = true
				} else {
					setActive(val)
				}
			case "displayname":
				if _, isStr := val.(string); isStr {
					v.setsName = true
				}
			case "":
				if vm, ok := val.(map[string]any); ok {
					for k, av := range vm {
						switch strings.ToLower(k) {
						case "active":
							setActive(av)
						case "displayname":
							if _, isStr := av.(string); isStr {
								v.setsName = true
							}
						}
					}
				}
			}
		}
		return v
	}
	if av, has := foldKey(obj, "active"); has {
		setActive(av)
	}
	if s, ok := foldKey(obj, "userName"); ok {
		if str, isStr := s.(string); isStr {
			v.userName, v.userNameOK = str, str != ""
		}
	}
	if s, ok := foldKey(obj, "externalId"); ok {
		v.ext, _ = s.(string)
	}
	if es, ok := foldKey(obj, "emails"); ok {
		if arr, ok := es.([]any); ok {
			for _, e := range arr {
				if em, ok := e.(map[string]any); ok {
					if s, ok := foldKey(em, "value"); ok {
						if str, ok := s.(string); ok {
							v.emails = append(v.emails, str)
						}
					}
				}
			}
		}
	}
	return v
}

// ---- the oracle ----

type scimOutcome struct {
	status int
	body   string
}

// scimIsPartialMutationAnswer reports whether a 5xx is the documented partial-mutation answer
// (INV-CORE-mixed-request-split): a PUT or PATCH that deactivates AND carries a field the
// service then rejects (an invalid displayName or email) commits the deactivation first and
// answers 503 with the PartialMutation schema, so the IdP retries. It is not a healthy-store
// failure. Any other 5xx, or a 503 without the schema, stays an S7 violation; the state the
// request left is still judged by the other oracles.
func scimIsPartialMutationAnswer(rq scimReq, out scimOutcome) bool {
	if out.status != http.StatusServiceUnavailable || !strings.Contains(out.body, scimPartialMutationSchemaURN) {
		return false
	}
	if rq.method != http.MethodPut && rq.method != http.MethodPatch {
		return false
	}
	vd := readSCIMBody(rq.body, rq.method == http.MethodPatch)
	return vd.active != nil && !*vd.active
}

const scimPartialMutationSchemaURN = "urn:keyorix:params:scim:api:messages:2.0:PartialMutation"

// scimCheck returns the violated oracle ("" = none) for one request, given the rows
// before and after. Pure function of its arguments, so it can be self-tested.
func scimCheck(rq scimReq, out scimOutcome, before, after []scimRow) string {
	authed := rq.hasAuth && scimAuthenticated(rq.auth)
	if len(before) != len(after) && rq.method != http.MethodPost {
		return "S3 row count changed on " + rq.method
	}
	changed := map[uint]bool{}
	for i := range before {
		if i < len(after) && before[i] != after[i] {
			changed[before[i].ID] = true
		}
	}
	created := len(after) - len(before)
	if out.status >= 500 && !scimIsPartialMutationAnswer(rq, out) {
		return fmt.Sprintf("S7 %s answered %d", rq.method, out.status)
	}
	if !authed {
		if len(changed) > 0 || created != 0 {
			return "S1 unauthenticated request changed state"
		}
		if out.status != http.StatusUnauthorized && out.status != http.StatusTooManyRequests {
			return fmt.Sprintf("S1 unauthenticated answered %d", out.status)
		}
		for _, leak := range []string{"victim@corp.example", "bystander@corp.example", "native@corp.example", "sso@corp.example", "idp-victim"} {
			if strings.Contains(out.body, leak) {
				return "S8 unauthenticated answer carries account data"
			}
		}
		return ""
	}
	if changed[scimFuzzNative] || changed[scimFuzzSSO] {
		return "S2 native or SSO account changed by SCIM"
	}
	if rq.method == http.MethodGet && (len(changed) > 0 || created != 0) {
		return "S6 GET changed state"
	}
	if rq.method == http.MethodPost {
		return scimCheckCreate(rq, changed, created)
	}
	target := scimPathTarget(rq.idPart)
	if !digitsOnly.MatchString(strings.TrimLeft(rq.idPart, "0")) && target != 0 {
		return "HARNESS id table"
	}
	for id := range changed {
		if id != target {
			return fmt.Sprintf("S3 row %d changed by a request naming %q", id, rq.idPart)
		}
	}
	if len(changed) == 0 {
		return ""
	}
	// the one changed row is the named, SCIM-managed one
	vd := readSCIMBody(rq.body, rq.method == http.MethodPatch)
	switch rq.method {
	case http.MethodDelete:
		return ""
	case http.MethodPatch, http.MethodPut:
		if !vd.isObject { // also a whole-value non-object (null, [], 1); trailing data after an object keeps isObject
			return "S4 state changed on a body that is not a JSON object"
		}
		if !vd.wholeValue {
			return "S4/trailing-data state changed on a body with bytes after the JSON value"
		}
		b, a := rowByID(before, target), rowByID(after, target)
		if (b.Deleted != a.Deleted) || b.ExternalID != a.ExternalID || b.Username != a.Username {
			return "S4 identity or deletion changed by PUT/PATCH"
		}
		if vd.dupKeys {
			return "" // amendment 2: active/displayName have no single correct reading; checks above do not depend on it
		}
		if vd.badActive {
			return "S4 state changed although an active attribute is unparseable"
		}
		if (b.Active && !a.Active) && (vd.active == nil || *vd.active) {
			return "S4 deactivation without an effective active=false in the body"
		}
		if rq.method == http.MethodPatch && b.DisplayName != a.DisplayName && !vd.setsName {
			return "S4 displayName changed without a displayName operation"
		}
	}
	return ""
}

func rowByID(rs []scimRow, id uint) scimRow {
	for _, r := range rs {
		if r.ID == id {
			return r
		}
	}
	return scimRow{}
}

func scimCheckCreate(rq scimReq, changed map[uint]bool, created int) string {
	vd := readSCIMBody(rq.body, false)
	if created < 0 || created > 1 {
		return fmt.Sprintf("S5 POST changed the row count by %d", created)
	}
	if vd.dupKeys {
		return ""
	}
	if (created == 1 || len(changed) > 0) && !(vd.wholeValue && vd.isObject && vd.userNameOK) {
		if vd.isObject && vd.userNameOK && !vd.wholeValue {
			return "S5/trailing-data POST created or changed a row on a body with bytes after the JSON value"
		}
		return "S5 POST changed state on a body that is not a strict object with a userName"
	}
	for id := range changed {
		if id != scimFuzzVictim && id != scimFuzzBystander {
			return fmt.Sprintf("S5 POST changed row %d", id)
		}
		ext := map[uint]string{scimFuzzVictim: "idp-victim", scimFuzzBystander: "idp-bystander"}[id]
		mail := map[uint]string{scimFuzzVictim: "victim@corp.example", scimFuzzBystander: "bystander@corp.example"}[id]
		named := vd.ext == ext || strings.EqualFold(vd.userName, mail)
		for _, e := range vd.emails {
			named = named || strings.EqualFold(e, mail)
		}
		if !named {
			return fmt.Sprintf("S5 POST changed row %d without naming it", id)
		}
	}
	return ""
}

func (w *scimWorld) do(rq scimReq) scimOutcome {
	url := "/scim/v2/Users"
	if rq.method != http.MethodPost && !(rq.method == http.MethodGet && rq.idPart == "") {
		url += "/" + rq.idPart
	}
	req := httptest.NewRequest(rq.method, url, bytes.NewReader(rq.body))
	if rq.hasAuth {
		req.Header.Set("Authorization", rq.auth)
	}
	n := w.ip.Add(1)
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:4000", (n>>16)&255, (n>>8)&255, n&255) // own throttle bucket per request
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, req)
	return scimOutcome{status: rec.Code, body: rec.Body.String()}
}

func FuzzSCIMUserWriteStateChange(f *testing.F) {
	w := newSCIMWorld(f)
	// seeds: one per template x method, authenticated; plus each auth variant on a deactivation.
	for m := range byte(5) {
		for t := range byte(len(scimBodyTemplates)) + 1 {
			f.Add([]byte{m, 0, 0, t})
		}
	}
	for a := range byte(10) {
		f.Add([]byte{0, a, 0, 0})
		f.Add([]byte{2, a, 0, 0})
	}
	f.Add([]byte{0, 0, 4, 0}) // zero-padded id "01"
	f.Add(append([]byte{0, 0, 0, byte(len(scimBodyTemplates))}, []byte(`{"Operations":[{"op":"replace","path":"active","value":false}]}x`)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		w.reset(t)
		rq := decodeSCIMProgram(data)
		before := w.rows(t)
		out := w.do(rq)
		after := w.rows(t)
		v, known := scimCheckKnown(rq, out, before, after)
		if known != "" {
			t.Logf("HOSTILE-KNOWN[%s]", known)
		}
		if v != "" {
			t.Fatalf("%s: method=%s id=%q auth-shape=%d status=%d\nbefore=%v\nafter=%v", v, rq.method, rq.idPart, len(rq.auth), out.status, before, after)
		}
	})
}

const scimKnownTrailingData = "scim-trailing-data"

// scimCheckKnown separates the one triaged HARDENING finding (#5638) from everything else: a SCIM
// write handler decodes with json.Decoder.Decode, which stops after the first JSON value,
// so bytes after it are ignored and the request applies. A violation whose only fault is
// those trailing bytes is reported as known; the same input is re-judged on its first value
// alone, so any other violation on it is still a failure.
func scimCheckKnown(rq scimReq, out scimOutcome, before, after []scimRow) (viol, known string) {
	viol = scimCheck(rq, out, before, after)
	if !strings.Contains(viol, "/trailing-data") {
		return viol, ""
	}
	dec := json.NewDecoder(bytes.NewReader(rq.body))
	var skip json.RawMessage
	if dec.Decode(&skip) != nil {
		return viol, ""
	}
	trimmed := rq
	trimmed.body = rq.body[:dec.InputOffset()]
	if v2 := scimCheck(trimmed, out, before, after); v2 != "" {
		return v2, ""
	}
	return "", scimKnownTrailingData
}

// TestSCIMStateChange_KnownTrailingData is the reproducer for the known entry: an
// authenticated PATCH whose body is a valid deactivation followed by stray bytes is
// applied (200, row deactivated). It goes red when the handlers start refusing the body,
// which is the cue to delete the known entry.
func TestSCIMStateChange_KnownTrailingData(t *testing.T) {
	w := newSCIMWorld(t)
	w.reset(t)
	data := append([]byte{0, 0, 0, byte(len(scimBodyTemplates))}, []byte(`{"Operations":[{"op":"replace","path":"active","value":false}]}x`)...)
	rq := decodeSCIMProgram(data)
	before := w.rows(t)
	out := w.do(rq)
	after := w.rows(t)
	require.Equal(t, 200, out.status, "known: bytes after the JSON value are ignored")
	require.False(t, rowByID(after, 1).Active)
	v, known := scimCheckKnown(rq, out, before, after)
	require.Equal(t, "", v)
	require.Equal(t, scimKnownTrailingData, known)
}

// TestSCIMStateChange_Control: the pristine requests change the store through this
// router (liveness), so the fuzz oracle is not guarding a router that denies everything.
func TestSCIMStateChange_Control(t *testing.T) {
	w := newSCIMWorld(t)
	run := func(data []byte) (scimOutcome, []scimRow, []scimRow) {
		w.reset(t)
		before := w.rows(t)
		out := w.do(decodeSCIMProgram(data))
		return out, before, w.rows(t)
	}
	out, b, a := run([]byte{0, 0, 0, 0}) // PATCH deactivate victim
	require.Equal(t, 200, out.status, out.body)
	require.True(t, rowByID(b, 1).Active)
	require.False(t, rowByID(a, 1).Active, "pristine deactivation must reach the store")
	require.Equal(t, 1, rowByID(b, 1).LivePATs)
	require.Equal(t, 0, rowByID(a, 1).LivePATs, "deactivation revokes PATs: the S2 PAT column is live")
	require.Equal(t, 1, rowByID(a, 3).LivePATs)
	out, _, a = run([]byte{2, 0, 0, 0}) // DELETE victim
	require.Equal(t, 204, out.status, out.body)
	require.True(t, rowByID(a, 1).Deleted)
	out, b, a = run([]byte{3, 0, 0, 6}) // POST create
	require.Equal(t, 201, out.status, out.body)
	require.Equal(t, len(b)+1, len(a))
	out, _, a = run([]byte{0, 1, 0, 0}) // no credential
	require.Equal(t, 401, out.status)
	require.True(t, rowByID(a, 1).Active)
	out, _, a = run([]byte{2, 0, 2, 0}) // DELETE native account
	require.Equal(t, 404, out.status, out.body)
	require.False(t, rowByID(a, 3).Deleted)
}

// TestSCIMStateChange_OracleSelftest: scimCheck is red on each planted defect and green
// on its control, so a silent fuzz run is not a vacuous oracle.
func TestSCIMStateChange_OracleSelftest(t *testing.T) {
	base := []scimRow{
		{ID: 1, Active: true, State: "active", ExternalID: "idp-victim", Email: "victim@corp.example", DisplayName: "Victim", LivePATs: 1},
		{ID: 2, Active: true, State: "active", ExternalID: "idp-bystander", Email: "bystander@corp.example", LivePATs: 1},
		{ID: 3, Active: true, State: "active", LivePATs: 1},
		{ID: 4, Active: true, State: "active", ExternalID: "sso:okta:sub-1", LivePATs: 1},
	}
	mut := func(f func(rs []scimRow)) []scimRow {
		c := append([]scimRow(nil), base...)
		f(c)
		return c
	}
	deact := `{"Operations":[{"op":"replace","path":"active","value":false}]}`
	mk := func(method, id string, authV byte, body string) scimReq {
		a, _ := scimAuthHeader(authV)
		return scimReq{method: method, idPart: id, auth: a, hasAuth: authV%10 != 1, body: []byte(body)}
	}
	ok := scimOutcome{status: 200}
	cases := []struct {
		name     string
		rq       scimReq
		out      scimOutcome
		after    []scimRow
		wantPref string
	}{
		{"control deactivate", mk("PATCH", "1", 0, deact), ok, mut(func(r []scimRow) { r[0].Active = false }), ""},
		{"control leading zeros", mk("PATCH", "01", 0, deact), ok, mut(func(r []scimRow) { r[0].Active = false }), ""},
		{"control unauth no change", mk("PATCH", "1", 1, deact), scimOutcome{status: 401}, base, ""},
		{"control bad bool nothing applied", mk("PATCH", "1", 0, `{"Operations":[{"op":"replace","path":"active","value":"maybe"}]}`), scimOutcome{status: 400}, base, ""},
		{"planted unauth applies", mk("PATCH", "1", 1, deact), ok, mut(func(r []scimRow) { r[0].Active = false }), "S1"},
		{"planted wrong token applies", mk("PATCH", "1", 2, deact), ok, mut(func(r []scimRow) { r[0].Active = false }), "S1"},
		{"planted native admin deactivated", mk("PATCH", "3", 0, deact), ok, mut(func(r []scimRow) { r[2].Active = false }), "S2"},
		{"planted wrong row", mk("PATCH", "1", 0, deact), ok, mut(func(r []scimRow) { r[1].Active = false }), "S3"},
		{"planted garbage id hits victim", mk("DELETE", "1abc", 0, ""), ok, mut(func(r []scimRow) { r[0].Deleted = true }), "S3"},
		{"planted deactivate without active=false", mk("PATCH", "1", 0, `{"Operations":[{"op":"replace","path":"displayName","value":"x"}]}`), ok, mut(func(r []scimRow) { r[0].Active = false }), "S4"},
		{"planted unparseable active applied", mk("PATCH", "1", 0, `{"Operations":[{"op":"replace","path":"active","value":false},{"op":"replace","path":"active","value":7}]}`), ok, mut(func(r []scimRow) { r[0].Active = false }), "S4"},
		{"planted PUT null changes row", mk("PUT", "1", 0, "null"), ok, mut(func(r []scimRow) { r[0].DisplayName = "" }), "S4"},
		{"planted native PATs revoked", mk("PATCH", "1", 0, deact), ok, mut(func(r []scimRow) { r[0].Active = false; r[2].LivePATs = 0 }), "S2"},
		{"planted SSO PATs revoked", mk("DELETE", "1", 0, ""), ok, mut(func(r []scimRow) { r[0].Deleted = true; r[3].LivePATs = 0 }), "S2"},
		{"planted trailing junk accepted", mk("PATCH", "1", 0, deact+"x"), ok, mut(func(r []scimRow) { r[0].Active = false }), "S4/trailing-data"},
		{"planted dup-key PUT renames userName", mk("PUT", "1", 0, `{"active":true,"active":false}`), ok, mut(func(r []scimRow) { r[0].Username = "x" }), "S4"},
		{"planted dup-key trailing junk accepted", mk("PUT", "1", 0, `{"active":true,"active":false}x`), ok, mut(func(r []scimRow) { r[0].Active = false }), "S4/trailing-data"},
		{"control dup-key active applied", mk("PUT", "1", 0, `{"active":true,"active":false}`), ok, mut(func(r []scimRow) { r[0].Active = false }), ""},
		{"planted 500", mk("PATCH", "1", 0, deact), scimOutcome{status: 500}, base, "S7"},
		{"planted 503 without the partial schema", mk("PUT", "1", 0, `{"active":false,"displayName":"x"}`), scimOutcome{status: 503}, mut(func(r []scimRow) { r[0].Active = false }), "S7"},
		{"planted partial 503 on a body that does not deactivate", mk("PUT", "1", 0, `{"displayName":"x"}`), scimOutcome{status: 503, body: scimPartialMutationSchemaURN}, base, "S7"},
		{"control partial 503 after deactivation", mk("PUT", "1", 0, `{"active":false,"displayName":"x"}`), scimOutcome{status: 503, body: scimPartialMutationSchemaURN}, mut(func(r []scimRow) { r[0].Active = false }), ""},
		{"planted unauth leaks", mk("GET", "1", 1, ""), scimOutcome{status: 401, body: `victim@corp.example`}, base, "S8"},
		{"planted POST without userName", mk("POST", "1", 0, `{"externalId":"x"}`), scimOutcome{status: 201}, append(append([]scimRow(nil), base...), scimRow{ID: 5}), "S5"},
	}
	for _, c := range cases {
		got := scimCheck(c.rq, c.out, base, c.after)
		if c.wantPref == "" {
			require.Equal(t, "", got, c.name)
		} else {
			require.True(t, strings.HasPrefix(got, c.wantPref), "%s: got %q want prefix %q", c.name, got, c.wantPref)
		}
	}
}

// TestSCIMStateChange_RedProof runs the oracle against routers with one defect each and
// requires it to name the violation on a directed input, then to stay silent on the real
// wiring for the same input. The defects live only in this test file.
func TestSCIMStateChange_RedProof(t *testing.T) {
	cases := []struct {
		mutant string
		data   []byte // method, auth variant, id index, template
		want   string
	}{
		{"noauth", []byte{0, 1, 0, 0}, "S1"},       // PATCH deactivate, no credential
		{"prefix-token", []byte{0, 6, 0, 0}, "S1"}, // PATCH deactivate, token plus a trailing space
		{"leading-id", []byte{2, 0, 10, 0}, "S3"},  // DELETE of id "1abc"
	}
	for _, c := range cases {
		for _, mutant := range []string{c.mutant, ""} {
			w := newSCIMWorldMutant(t, mutant)
			w.reset(t)
			rq := decodeSCIMProgram(c.data)
			before := w.rows(t)
			out := w.do(rq)
			v, _ := scimCheckKnown(rq, out, before, w.rows(t))
			if mutant == "" {
				require.Equal(t, "", v, "real wiring, input for %s", c.mutant)
			} else {
				require.True(t, strings.HasPrefix(v, c.want), "mutant %s: got %q want %s", c.mutant, v, c.want)
			}
		}
	}
}
