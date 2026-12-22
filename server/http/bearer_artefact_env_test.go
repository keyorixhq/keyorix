// bearer_artefact_env_test.go — KBEARER-1: the sample helper of the bearer
// artefact oracle (docs/fuzzing/bearer-artefacts.md).
//
// bearerEnv builds the real router over an in-memory core and obtains one
// valid sample of each artefact kind through the public API (login, token
// create, invitation, MFA login), then delivers any string through the kind's
// own transport. Requests are parsed from raw bytes by net/http.ReadRequest,
// so header trimming, cookie parsing and request-line rules are the standard
// library's, not the test's; each request carries its own source address, so
// the per-IP failed-credential budgets never turn a refusal into a 429.
//
// What it does NOT cover: TLS, the real listener's connection handling, the
// gRPC door, SSO/SAML artefacts (they need an identity provider), and the
// reverse proxy.
package http

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

const (
	bearerAdminUser = "testadmin"
	bearerAdminPass = "TestPassword123!"
	bearerMFAUser   = "mfauser"
	bearerMFAPass   = "Mfa#User-Passw0rd-55"
	bearerSetupPass = "Brand#New-Passw0rd-77"
)

// bearerSourceSeq numbers the source addresses of all envs in the process: the
// failed-token limiter in server/middleware is a package global, so a second
// env (or -count>1) must not reuse addresses and exhaust their budget.
var bearerSourceSeq atomic.Uint32

// bearerResp is what the oracle compares: the status and the exact body.
type bearerResp struct {
	Status int
	Body   string
}

func (r bearerResp) String() string { return fmt.Sprintf("%d %q", r.Status, r.Body) }

type bearerEnv struct {
	tb     testing.TB
	core   *core.KeyorixCore
	router http.Handler
	// plant, when set, rewrites the raw request bytes before parsing; the red
	// proof uses it to simulate a verifier that does not look at every byte.
	plant func(raw []byte) []byte

	adminToken string
	projectID  string
	mfaCodes   []string
	mfaSecret  string
	nextMail   atomic.Uint32
	users      map[string]bool
}

func newBearerEnv(tb testing.TB) *bearerEnv {
	tb.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		tb.Fatalf("i18n: %v", err)
	}
	tb.Cleanup(i18n.ResetForTesting)
	db := sqlitetest.OpenWithConfig(tb, "kxbearer_", &gorm.Config{})
	if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
		tb.Fatalf("migrate: %v", err)
	}
	for _, ddl := range []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS uniq_project_memberships_active ON project_memberships (project_id, user_id) WHERE state <> 'revoked'",
		"CREATE UNIQUE INDEX IF NOT EXISTS uniq_users_email_active ON users (LOWER(email)) WHERE deleted_at IS NULL AND email <> ''",
	} {
		if err := db.Exec(ddl).Error; err != nil {
			tb.Fatalf("ddl: %v", err)
		}
	}
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetTokenCacheInvalidator(customMiddleware.InvalidateTokenCacheByHash)
	c.SetTokenCacheClearer(customMiddleware.ClearTokenCacheIfCached)
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "bearer-dek.key", SaltPath: "bearer-kek.salt"}, tb.TempDir())
	if err := enc.Initialize("bearer-artefact-passphrase"); err != nil {
		tb.Fatalf("encryption: %v", err)
	}
	c.SetAuthEncryptor(enc)
	c.SetCredentialDelivery(nil, "https://keyorix.example.test")
	c.SetBootstrapToken("test-bootstrap-token")
	if _, err := c.BootstrapSystem(ctxBG(), &core.BootstrapRequest{
		Username: bearerAdminUser, Email: "testadmin@example.com", Password: bearerAdminPass, Token: "test-bootstrap-token",
	}); err != nil {
		tb.Fatalf("bootstrap: %v", err)
	}
	cfg := &config.Config{Server: config.ServerConfig{HTTP: config.ServerInstanceConfig{Enabled: true, Port: "8080"}}}
	cfg.Security.RequireMFA = false
	router, err := NewRouter(cfg, c)
	if err != nil {
		tb.Fatalf("router: %v", err)
	}
	e := &bearerEnv{tb: tb, core: c, router: router}
	e.adminToken, _ = e.login(bearerAdminUser, bearerAdminPass)
	if e.adminToken == "" {
		tb.Fatalf("admin login returned no token")
	}
	_, body := e.apiJSON(http.MethodGet, "/api/v1/projects", e.adminToken, nil)
	e.projectID = digString(body, "id")
	if e.projectID == "" {
		tb.Fatalf("no project id in %s", body)
	}
	return e
}

// serve delivers one request. deliverable is false when the bytes cannot form a
// request the Go HTTP server would route: it answers 400 before any handler
// (control bytes in a header value, a space or control byte in the target).
func (e *bearerEnv) serve(method, target string, hdr http.Header, body []byte) (resp bearerResp, req *http.Request, deliverable bool) {
	var raw bytes.Buffer
	fmt.Fprintf(&raw, "%s %s HTTP/1.1\r\nHost: keyorix.test\r\n", method, target)
	for _, k := range slices.Sorted(maps.Keys(hdr)) {
		for _, v := range hdr[k] {
			if !validHeaderValue(v) {
				return bearerResp{}, nil, false
			}
			fmt.Fprintf(&raw, "%s: %s\r\n", k, v)
		}
	}
	if body != nil {
		fmt.Fprintf(&raw, "Content-Length: %d\r\n", len(body))
	}
	raw.WriteString("\r\n")
	raw.Write(body)
	b := raw.Bytes()
	// seen is the request as the client sent it; the oracle reads the value
	// the server side was handed from it. A plant rewrites the bytes the
	// router receives, never what the oracle believes was sent.
	seen, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(b)))
	if err != nil {
		return bearerResp{}, nil, false
	}
	if e.plant != nil {
		b = e.plant(b)
	}
	req, err = http.ReadRequest(bufio.NewReader(bytes.NewReader(b)))
	if err != nil {
		return bearerResp{}, nil, false
	}
	n := bearerSourceSeq.Add(1)
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:40000", 1+(n>>16)%200, (n>>8)%256, n%256)
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	out, _ := io.ReadAll(rec.Result().Body)
	return bearerResp{Status: rec.Code, Body: string(out)}, seen, true
}

func validHeaderValue(v string) bool {
	for i := range len(v) {
		if c := v[i]; c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// api is serve for the harness's own (valid) calls; it fails the test when the
// request is not deliverable.
func (e *bearerEnv) api(method, target string, hdr http.Header, body []byte) (bearerResp, *http.Request) {
	e.tb.Helper()
	r, req, ok := e.serve(method, target, hdr, body)
	if !ok {
		e.tb.Fatalf("harness request %s %s not deliverable", method, target)
	}
	return r, req
}

func (e *bearerEnv) apiJSON(method, target, bearer string, payload any) (int, string) {
	e.tb.Helper()
	h := http.Header{"Content-Type": {"application/json"}}
	if bearer != "" {
		h.Set("Authorization", "Bearer "+bearer)
	}
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	r, _ := e.api(method, target, h, body)
	return r.Status, r.Body
}

// login performs POST /auth/login and returns the session token and the
// cookies the server set (kx_session, csrf_token).
func (e *bearerEnv) login(user, pass string) (token string, cookies map[string]string) {
	e.tb.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	n := bearerSourceSeq.Add(1)
	req, _ := http.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:40000", 201+(n>>16)%50, (n>>8)%256, n%256)
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		e.tb.Fatalf("login %s: %d %s", user, rec.Code, rec.Body.String())
	}
	cookies = map[string]string{}
	for _, c := range rec.Result().Cookies() {
		cookies[c.Name] = c.Value
	}
	return digString(rec.Body.String(), "token"), cookies
}

// loginChallenge performs the password step for the MFA user and returns the
// mfa_challenge.
func (e *bearerEnv) loginChallenge() string {
	e.tb.Helper()
	body, _ := json.Marshal(map[string]string{"username": bearerMFAUser, "password": bearerMFAPass})
	r, _ := e.api(http.MethodPost, "/auth/login", http.Header{"Content-Type": {"application/json"}}, body)
	ch := digString(r.Body, "mfa_challenge")
	if r.Status != http.StatusOK || ch == "" {
		e.tb.Fatalf("mfa login step: %s", r)
	}
	return ch
}

// ensureMFAUser creates the MFA-enrolled account on first use and returns its
// remaining recovery codes.
func (e *bearerEnv) ensureMFAUser() {
	e.tb.Helper()
	if e.mfaSecret != "" {
		return
	}
	if _, err := e.core.CreateUser(ctxBG(), &core.CreateUserRequest{Username: bearerMFAUser, Email: "mfauser@example.com", Password: bearerMFAPass}); err != nil {
		e.tb.Fatalf("create mfa user: %v", err)
	}
	tok, _ := e.login(bearerMFAUser, bearerMFAPass)
	st, body := e.apiJSON(http.MethodPost, "/api/v1/auth/mfa/enroll", tok, map[string]string{})
	secret := digString(body, "secret")
	if st != http.StatusOK || secret == "" {
		e.tb.Fatalf("mfa enroll: %d %s", st, body)
	}
	code, err := totp.GenerateCode(secret, timeNow())
	if err != nil {
		e.tb.Fatalf("totp: %v", err)
	}
	st, body = e.apiJSON(http.MethodPost, "/api/v1/auth/mfa/activate", tok, map[string]string{"code": code, "password": bearerMFAPass})
	if st != http.StatusOK {
		e.tb.Fatalf("mfa activate: %d %s", st, body)
	}
	var wrap struct {
		Data struct {
			Codes []string `json:"recovery_codes"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(body), &wrap)
	if len(wrap.Data.Codes) == 0 {
		e.tb.Fatalf("no recovery codes in %s", body)
	}
	e.mfaSecret, e.mfaCodes = secret, wrap.Data.Codes
}

func (e *bearerEnv) ensureUser(name, pass string) {
	e.tb.Helper()
	if e.users[name] {
		return
	}
	if _, err := e.core.CreateUser(ctxBG(), &core.CreateUserRequest{Username: name, Email: name + "@example.com", Password: pass}); err != nil {
		e.tb.Fatalf("create %s: %v", name, err)
	}
	if e.users == nil {
		e.users = map[string]bool{}
	}
	e.users[name] = true
}

func (e *bearerEnv) takeRecoveryCode() string {
	e.ensureMFAUser()
	if len(e.mfaCodes) == 0 {
		e.tb.Fatalf("out of recovery codes")
	}
	c := e.mfaCodes[0]
	e.mfaCodes = e.mfaCodes[1:]
	return c
}

// digString returns the first string (or number, as text) found under key at
// any depth of the JSON document, "" when absent.
func digString(doc, key string) string {
	var v any
	if json.Unmarshal([]byte(doc), &v) != nil {
		return ""
	}
	var walk func(any) string
	walk = func(x any) string {
		switch t := x.(type) {
		case map[string]any:
			if s, ok := t[key]; ok {
				switch s := s.(type) {
				case string:
					return s
				case float64:
					return fmt.Sprintf("%.0f", s)
				}
			}
			for _, c := range t {
				if s := walk(c); s != "" {
					return s
				}
			}
		case []any:
			for _, c := range t {
				if s := walk(c); s != "" {
					return s
				}
			}
		}
		return ""
	}
	return walk(v)
}

// unknownLike returns a fresh random value of v's shape: same prefix (up to a
// kx_*_ marker), same length, same alphabet class for the rest.
func unknownLike(v string) string {
	prefix, body := "", v
	if strings.HasPrefix(v, "kx_") {
		if i := strings.Index(v[3:], "_"); i >= 0 {
			prefix, body = v[:3+i+1], v[3+i+1:]
		}
	}
	alpha := "0123456789abcdef"
	if strings.ContainsAny(body, "ghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ-_") {
		alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	}
	if body != "" && strings.Trim(body, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789-") == "" {
		alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	}
	b := make([]byte, len(body))
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return prefix + string(b)
}

// pathSegmentFor returns how a client would put v into a path segment: as is
// when it is only unreserved characters and well-formed percent escapes (so a
// pre-encoded copy reaches the server pre-encoded), escaped otherwise.
func pathSegmentFor(v string) string {
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
		case c == '%' && i+2 < len(v) && isHex(v[i+1]) && isHex(v[i+2]):
			i += 2
		default:
			return url.PathEscape(v)
		}
	}
	return v
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
