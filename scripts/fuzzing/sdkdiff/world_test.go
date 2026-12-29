package sdkdiff

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
	httpserver "github.com/keyorixhq/keyorix/server/http"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

const (
	adminUser     = "testadmin"
	adminPassword = "TestPassword123!"
	memberUser    = "member1"
	memberPass    = "Xk7#Qp2$Rn5@Wv9!"
)

// world is one fresh in-process server (real router, middleware, handlers,
// core, crypto and SQLite storage) with a request log in front of it. Every
// leg of a sequence gets its own world, so ids and state start identical.
type world struct {
	t         testing.TB
	srv       *httptest.Server
	db        *gorm.DB
	admin     string // admin session token: harness only, never printed or logged
	memberID  uint
	projects  map[string]uint // name -> id
	envs      map[string]uint // "project/env" -> id
	auditBase uint

	mu      sync.Mutex
	logging bool
	log     []RawReq
}

// recorder captures status and size of a response without altering it.
type recorder struct {
	http.ResponseWriter
	status int
	n      int
	head   []byte
}

func (r *recorder) WriteHeader(c int) { r.status = c; r.ResponseWriter.WriteHeader(c) }
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if room := 1<<16 - len(r.head); room > 0 {
		r.head = append(r.head, b[:min(room, len(b))]...)
	}
	r.n += len(b)
	return r.ResponseWriter.Write(b)
}
func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func newWorld(t testing.TB) *world {
	t.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	t.Cleanup(i18n.ResetForTesting)
	db := fuzzworld.OpenSQLite(t, sqlitetest.DSN("sdkdiff_"), 1)
	fuzzworld.Bootstrap(t, db)
	if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
		t.Fatalf("migrate test models: %v", err)
	}
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	// Runs before the database's Close (registered in OpenSQLite, cleanups are
	// last-in first-out) and after the server's: the last-used coalescer
	// re-arms its timer after every failed flush, so one left running against
	// the closed database keeps the whole world reachable for good.
	t.Cleanup(func() { c.StopLastUsed(context.Background()) })
	c.SetTokenCacheInvalidator(customMiddleware.InvalidateTokenCacheByHash)
	ls := store.NewLocalStorage(db)
	ctx := context.Background()

	c.SetBootstrapToken("test-bootstrap-token")
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: adminUser, Email: "testadmin@example.com", Password: adminPassword, Token: "test-bootstrap-token",
	}); err != nil {
		t.Logf("bootstrap: %v (may already be initialised)", err)
	}
	sess, _, err := c.Login(ctx, &core.LoginRequest{Username: adminUser, Password: adminPassword})
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	w := &world{t: t, db: db, admin: sess.SessionToken, projects: map[string]uint{}, envs: map[string]uint{}}
	for _, pn := range []string{"proja", "projb"} {
		p, err := ls.CreateProject(ctx, &models.Project{Name: pn})
		if err != nil {
			t.Fatalf("project %s: %v", pn, err)
		}
		e, err := ls.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: p.ID})
		if err != nil {
			t.Fatalf("env %s: %v", pn, err)
		}
		w.projects[pn], w.envs[pn+"/prod"] = p.ID, e.ID
	}
	m, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: memberUser, Email: "member1@x.io", Password: memberPass})
	if err != nil || m == nil {
		t.Fatalf("member user: %v", err)
	}
	w.memberID = m.ID

	router, err := httpserver.NewRouter(&config.Config{}, c)
	if err != nil {
		t.Fatalf("router: %v", err)
	}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		rec := &recorder{ResponseWriter: rw}
		router.ServeHTTP(rec, r)
		w.mu.Lock()
		defer w.mu.Unlock()
		if !w.logging {
			return
		}
		h := map[string][]string{}
		for _, k := range []string{"Accept", "Content-Type"} {
			if v := r.Header.Values(k); len(v) > 0 {
				h[k] = v
			}
		}
		if a := r.Header.Get("Authorization"); a != "" {
			scheme, _, _ := strings.Cut(a, " ") // scheme only: the token is never stored
			h["Authorization"] = []string{scheme}
		}
		w.log = append(w.log, RawReq{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: body, Header: h, Status: rec.status, RespLen: rec.n, Resp: rec.head})
	}))
	t.Cleanup(w.srv.Close)

	var maxAudit uint
	db.Model(&models.AuditEvent{}).Select("COALESCE(MAX(id),0)").Scan(&maxAudit)
	w.auditBase = maxAudit
	w.setLogging(true)
	return w
}

func (w *world) setLogging(on bool) { w.mu.Lock(); w.logging = on; w.mu.Unlock() }

func (w *world) logLen() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.log) }

func (w *world) logSince(i int) []RawReq {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]RawReq(nil), w.log[i:]...)
}

// call is the raw HTTP leg's client. It sends exactly the headers the raw leg
// is specified to send: Content-Type with a body, Authorization with a token, and
// no Accept (the OpenAPI document does not require one).
func (w *world) call(token, method, path string, body any) (int, []byte) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			w.t.Fatalf("marshal: %v", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, w.srv.URL+path, rd)
	if err != nil {
		w.t.Fatalf("request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	cl := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		w.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b
}

// query runs a read-only SQL statement into dest. A failing query (a renamed
// column, say) stops the test: it would otherwise leave an empty state on every
// leg, and identical empty states compare equal.
func (w *world) query(dest any, sql string, args ...any) {
	w.t.Helper()
	if err := w.db.Raw(sql, args...).Scan(dest).Error; err != nil {
		w.t.Fatalf("snapshot query failed: %v", err)
	}
}

// snapshot is the final server state and audit trail, with ids, timestamps
// and the secret values masked or hashed. Logging is off while it reads.
func (w *world) snapshot() (string, []string) {
	w.setLogging(false)
	defer w.setLogging(true)
	type secret struct {
		Name, Type, Description string
		Project, Env            uint
		Deleted                 bool
		Versions                int64
		Value                   string
	}
	var rows []struct {
		ID                       uint
		Name, Type, Description  string
		ProjectID, EnvironmentID uint
		Deleted                  bool
	}
	w.query(&rows, "SELECT id, name, type, description, project_id, environment_id, (deleted_at IS NOT NULL) AS deleted FROM secret_nodes ORDER BY id")
	var secrets []secret
	for _, r := range rows {
		s := secret{Name: r.Name, Type: r.Type, Description: r.Description, Project: r.ProjectID, Env: r.EnvironmentID, Deleted: r.Deleted}
		w.query(&s.Versions, "SELECT COUNT(*) FROM secret_versions WHERE secret_node_id = ?", r.ID)
		if !r.Deleted {
			code, b := w.call(w.admin, "GET", fmt.Sprintf("/api/v1/secrets/%d?include_value=true", r.ID), nil)
			s.Value = fmt.Sprintf("%d:%s", code, valueOf(b))
		}
		secrets = append(secrets, s)
	}
	var pats []struct {
		Name    string
		Revoked bool
		Scopes  string
	}
	w.query(&pats, "SELECT name, revoked, scopes FROM personal_access_tokens ORDER BY id")
	var members []string
	w.query(&members, "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ? ORDER BY r.name, ur.project_id", w.memberID)
	state, _ := json.Marshal(map[string]any{"secrets": secrets, "pats": pats, "member_roles": members})

	var ev []struct {
		EventType string
		Success   bool
		HasSecret bool
		ActorType string
	}
	w.query(&ev, "SELECT event_type, COALESCE(success, 1) AS success, (secret_node_id IS NOT NULL) AS has_secret, actor_type FROM audit_events WHERE id > ? ORDER BY id", w.auditBase)
	audit := make([]string, 0, len(ev))
	for _, e := range ev {
		audit = append(audit, fmt.Sprintf("%s/ok=%t/secret=%t/%s", e.EventType, e.Success, e.HasSecret, e.ActorType))
	}
	return string(state), audit
}

// valueOf extracts data.value from a read response and returns its short hash
// (the values are synthetic, but the snapshot never needs the plaintext).
func valueOf(b []byte) string {
	var r struct {
		Data struct {
			Value string `json:"value"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &r) != nil {
		return "<unparsed>"
	}
	return sha(r.Data.Value)
}

// listCount is the number of secrets in a list response (-1 when unparsable).
func listCount(b []byte) int {
	var r struct {
		Data struct {
			Secrets []json.RawMessage `json:"secrets"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &r) != nil {
		return -1
	}
	return len(r.Data.Secrets)
}
