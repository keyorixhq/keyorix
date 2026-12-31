package http

// AUTH-FSM-LEARN-1: learn the session state machine the auth API implements
// and diff it against the intended one (auth_fsm_intended_test.go). The
// learner is internal/fuzzutil/mealy; this file is the system under learning:
// an abstract alphabet of auth actions, each a concrete HTTP call sequence
// against a fresh in-process server, and an abstract observation per action.
// docs/fuzzing/auth-fsm-learn.md explains how to run it and read the report.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// The abstract alphabet. SSO callbacks are out of scope: driving one needs an
// external IdP or a signed SAML assertion, neither of which exists in-process.
const (
	symLoginOK        = "login-ok"
	symLoginBad       = "login-bad"
	symMFAOK          = "mfa-ok"
	symMFAFail        = "mfa-fail"
	symRefresh        = "refresh"
	symLogout         = "logout"
	symImpersonate    = "impersonate"
	symRestore        = "restore"
	symForcedReset    = "forced-reset"
	symChangePassword = "change-password"
	symPATCreate      = "pat-create"
	symPATRevoke      = "pat-revoke"
	symUsePAT         = "use-pat"
)

// Replay-only symbols (not learned): see fsmClient.step.
const (
	symCacheExpire = "cache-expire"
	symListTokens  = "list-tokens"
	symSuspend     = "suspend"
)

// symUseDead is not in authFSMReplayInputs: it is only used by explicit words
// (auth_fsm_dead_cred_test.go), so the ADR replay and its fuzz alphabet are unchanged.
const symUseDead = "use-dead"

// authFSMReplayInputs is what a replay word may use.
var authFSMReplayInputs = append(append([]string(nil), authFSMInputs...), symCacheExpire, symListTokens, symSuspend)

var authFSMInputs = []string{
	symLoginOK, symLoginBad, symMFAOK, symMFAFail, symRefresh, symLogout,
	symImpersonate, symRestore, symForcedReset, symChangePassword,
	symPATCreate, symPATRevoke, symUsePAT,
}

// Pinned limits. The account lockout is part of the model (bounded: two
// failures lock for longer than any word lasts). The per-IP login budget and
// the per-IP failed-token limiter are kept out of it by giving every request
// its own source address: they count requests, not session state, and would
// otherwise add a counting state per request (FuzzLoginThrottleConcurrency
// covers them).
const (
	fsmLockoutAttempts = 2
	fsmLockoutCooldown = 6 * time.Hour
	fsmStep            = 30 * time.Second // fake clock advance per MFA symbol = one TOTP step
	fsmSubject         = "testadmin"
	fsmSubjectPassword = "TestPassword123!"
)

// fsmTemplate is the seeded world every query starts from, built once.
type fsmTemplate struct {
	image []byte
	// open, when set, replaces the SQLite image as the per-query world (the
	// PostgreSQL backend of the transport diff): it returns a fresh copy of the
	// template and a release function.
	open       func(tb testing.TB) (*gorm.DB, func())
	enc        *encryption.Service
	totpSecret string // held in memory only, never written out
	opsToken   string // operator session, used only by forced-reset
	// mutate, when set, runs on every per-query database right after it is
	// opened: the planted-mutant hook of auth_fsm_dead_cred_test.go.
	mutate    func(tb testing.TB, db *gorm.DB)
	subjectID uint
	bobID     uint
}

func buildFSMTemplate(t *testing.T) *fsmTemplate { return buildFSMTemplateWith(t, nil) }

// fsmExtraSeed adds fixtures to the template world before it is frozen.
type fsmExtraSeed func(t *testing.T, db *gorm.DB, c *core.KeyorixCore, tpl *fsmTemplate)

func newFSMEncryptor(t *testing.T) *encryption.Service {
	t.Helper()
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "fsm-dek.key", SaltPath: "fsm-kek.salt"}, t.TempDir())
	if err := enc.Initialize("auth-fsm-learn-passphrase"); err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	return enc
}

// buildFSMTemplateWith builds the SQLite template image, with extra fixtures.
func buildFSMTemplateWith(t *testing.T, extra fsmExtraSeed) *fsmTemplate {
	t.Helper()
	enc := newFSMEncryptor(t)
	path := filepath.Join(t.TempDir(), "template.db")
	db := fuzzworld.OpenSQLite(t, path, 1)
	fuzzworld.Bootstrap(t, db)
	tpl := seedFSMWorld(t, db, enc, extra)
	sqlDB, _ := db.DB()
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close template: %v", err)
	}
	image, err := os.ReadFile(path) // #nosec G304 -- path is under t.TempDir()
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	tpl.image = image
	return tpl
}

// seedFSMWorld seeds a migrated, empty database with the learner's world:
// the MFA-enrolled subject, bob, and the operator ops.
func seedFSMWorld(t *testing.T, db *gorm.DB, enc *encryption.Service, extra fsmExtraSeed) *fsmTemplate {
	t.Helper()
	ctx := context.Background()
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetAuthEncryptor(enc)
	c.SetBootstrapToken("fsm-bootstrap-token")
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: fsmSubject, Email: "testadmin@example.com", Password: fsmSubjectPassword, Token: "fsm-bootstrap-token",
	}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	subject, err := c.Storage().GetUserByUsername(ctx, fsmSubject)
	if err != nil {
		t.Fatalf("subject: %v", err)
	}
	bob, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: "bob", Email: "bob@example.com", Password: "Zq-Pw-7#Kq2$Lm5x"})
	if err != nil {
		t.Fatalf("bob: %v", err)
	}
	ops, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: "ops", Email: "ops@example.com", Password: "Vx-Pw-4#Zr8$Tn1y"})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	// ops holds the subject's global roles so it may force a password reset on
	// it; seeded directly, as a fixture, not through the grant path under test.
	if err := db.Exec("INSERT INTO user_roles (user_id, role_id, project_id, environment_id) "+
		"SELECT ?, role_id, project_id, environment_id FROM user_roles WHERE user_id = ? ON CONFLICT DO NOTHING", ops.ID, subject.ID).Error; err != nil {
		t.Fatalf("ops roles: %v", err)
	}
	opsSession, _, err := c.Login(ctx, &core.LoginRequest{Username: "ops", Password: "Vx-Pw-4#Zr8$Tn1y"})
	if err != nil {
		t.Fatalf("ops login: %v", err)
	}
	_, secret, err := c.BeginMFAEnrollment(ctx, subject.ID)
	if err != nil {
		t.Fatalf("mfa enroll: %v", err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp: %v", err)
	}
	if _, err := c.ActivateMFA(ctx, subject.ID, code, fsmSubjectPassword, ""); err != nil {
		t.Fatalf("mfa activate: %v", err)
	}
	tpl := &fsmTemplate{enc: enc, totpSecret: secret, opsToken: opsSession.SessionToken, subjectID: subject.ID, bobID: bob.ID}
	if extra != nil {
		extra(t, db, c, tpl)
	}
	c.StopLastUsed(ctx)
	return tpl
}

// fsmCookie is a cookie the client holds; Path is honoured like a browser does.
type fsmCookie struct{ value, path string }

// fsmClock is the fake clock of one fsmClient. The server reads it from
// background goroutines (the async RecordLogin that VerifyMFA starts) while the
// test goroutine advances it, so it is synchronized, not a bare time.Time.
type fsmClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fsmClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fsmClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fsmClient is one query: a fresh server restored from the template and a
// browser-like client with a cookie jar. Client-side state (the last MFA
// challenge, the current password, the last PAT) lives only here and is
// never written anywhere.
type fsmClient struct {
	tb        testing.TB
	tpl       *fsmTemplate
	router    http.Handler
	core      *core.KeyorixCore
	closeDB   func()
	clk       *fsmClock
	jar       map[string]fsmCookie
	reqSeq    int
	challenge string
	password  string
	pwSeq     int
	pat       string
	patID     uint
	// dead holds every credential the client saw end (a logged-out session, a
	// revoked PAT) even after the jar or cl.pat dropped it, so cache-expire still
	// reaches its cache entry and use-dead can present it again.
	dead []fsmDead
}

type fsmDead struct{ kind, value string }

func (cl *fsmClient) markDead(kind, value string) {
	if value == "" {
		return
	}
	for _, d := range cl.dead {
		if d.value == value {
			return
		}
	}
	cl.dead = append(cl.dead, fsmDead{kind, value})
}

func newFSMClient(tb testing.TB, tpl *fsmTemplate, t0 time.Time) *fsmClient {
	var db *gorm.DB
	release := func() {
		if s, e := db.DB(); e == nil {
			_ = s.Close()
		}
	}
	if tpl.open != nil {
		db, release = tpl.open(tb)
	} else {
		db = fuzzworld.OpenSQLiteFromImage(tb, tpl.image)
	}
	if tpl.mutate != nil {
		tpl.mutate(tb, db)
	}
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetAuthEncryptor(tpl.enc)
	c.SetTokenCacheInvalidator(customMiddleware.InvalidateTokenCacheByHash)
	c.SetTokenCacheClearer(customMiddleware.ClearTokenCacheIfCached)
	c.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: fsmLockoutAttempts, Window: fsmLockoutCooldown,
		BaseCooldown: fsmLockoutCooldown, MaxCooldown: fsmLockoutCooldown,
	})
	cl := &fsmClient{tb: tb, tpl: tpl, core: c, clk: &fsmClock{t: t0}, jar: map[string]fsmCookie{}, password: fsmSubjectPassword}
	c.SetClockForTesting(cl.clk.Now)
	customMiddleware.ResetTokenAuthFailureLimiterForTest()
	r, err := NewRouter(&config.Config{}, c)
	if err != nil {
		tb.Fatalf("router: %v", err)
	}
	cl.router = r
	cl.closeDB = func() {
		c.StopLastUsed(context.Background())
		release()
	}
	return cl
}

type fsmResp struct {
	status int
	body   map[string]any
}

func (r fsmResp) data() map[string]any {
	d, _ := r.body["data"].(map[string]any)
	return d
}

// do sends one request. withJar sends the matching cookies (and the CSRF
// header on a state-changing method); bearer, if set, is sent instead.
func (cl *fsmClient) do(method, path string, body any, withJar bool, bearer string) fsmResp {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			cl.tb.Fatal(err)
		}
		rd = strings.NewReader(string(b))
	}
	req := httptest.NewRequest(method, path, rd)
	cl.reqSeq++
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:40000", 1+cl.reqSeq/65536, (cl.reqSeq/256)%256, cl.reqSeq%256)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if withJar {
		for name, ck := range cl.jar {
			if strings.HasPrefix(path, ck.path) {
				req.AddCookie(&http.Cookie{Name: name, Value: ck.value})
			}
		}
		if method != http.MethodGet {
			if ck, ok := cl.jar[customMiddleware.CSRFCookieName]; ok {
				req.Header.Set(customMiddleware.CSRFHeaderName, ck.value)
			}
		}
	}
	rec := httptest.NewRecorder()
	cl.router.ServeHTTP(rec, req)
	res := rec.Result()
	defer res.Body.Close() //nolint:errcheck
	if withJar {
		for _, ck := range res.Cookies() {
			if ck.MaxAge < 0 || ck.Value == "" || (!ck.Expires.IsZero() && ck.Expires.Before(cl.clk.Now())) {
				delete(cl.jar, ck.Name)
				continue
			}
			p := ck.Path
			if p == "" {
				p = "/"
			}
			cl.jar[ck.Name] = fsmCookie{value: ck.Value, path: p}
		}
	}
	out := fsmResp{status: res.StatusCode}
	raw, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(raw, &out.body)
	if fsmDebug && res.StatusCode >= 300 {
		// The refusal message only: response bodies can carry tokens.
		cl.tb.Logf("  %s %s -> %d %v %v", method, path, res.StatusCode, out.body["error"], out.body["message"])
	}
	return out
}

func statusClass(code int) string {
	switch {
	case code == http.StatusTooManyRequests:
		return "429"
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 400 && code < 500:
		return "4xx"
	default:
		return fmt.Sprintf("%dxx", code/100)
	}
}

// whoami labels a profile response: the abstract session state. Usernames
// and flags only; never a token or a cookie value.
func whoami(r fsmResp) string {
	switch r.status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "anon"
	case http.StatusForbidden:
		return "restricted"
	case http.StatusTooManyRequests:
		return "throttled"
	default:
		return fmt.Sprintf("other-%d", r.status)
	}
	d := r.data()
	name, _ := d["username"].(string)
	switch name {
	case fsmSubject:
		name = "admin"
	case "bob":
	default:
		name = "user?"
	}
	if imp, ok := d["impersonation"].(map[string]any); ok && imp != nil {
		name = "imp-" + name
	}
	if steps, ok := d["pending_steps"].([]any); ok && len(steps) > 0 {
		name += "+setup"
	}
	return name
}

// probe is the observation after every symbol: who the jar's session is,
// plus whether the client still holds the stashed admin session cookie.
func (cl *fsmClient) probe() string {
	label := whoami(cl.do(http.MethodGet, "/api/v1/auth/profile", nil, true, ""))
	if _, ok := cl.jar[customMiddleware.AdminSessionCookieName]; ok {
		label += "+stash"
	}
	return label
}

// wrongTOTP returns a six-digit code that matches none of the steps the
// server accepts at the current fake time.
func (cl *fsmClient) wrongTOTP() string {
	for _, cand := range []string{"000000", "111111", "222222", "333333"} {
		ok := true
		for _, d := range []time.Duration{-fsmStep, 0, fsmStep} {
			if c, _ := totp.GenerateCode(cl.tpl.totpSecret, cl.clk.Now().Add(d)); c == cand {
				ok = false
			}
		}
		if ok {
			return cand
		}
	}
	return "444444"
}

const fsmNoChallenge = "no-challenge-held"

// fsmDebug (KEYORIX_AUTH_FSM_DEBUG=1, with the replay test) logs why each
// refused request was refused.
var fsmDebug = os.Getenv("KEYORIX_AUTH_FSM_DEBUG") == "1"

// step performs one abstract symbol and returns its observation.
func (cl *fsmClient) step(sym string) string {
	switch sym {
	case symUsePAT:
		pat := cl.pat
		if pat == "" {
			pat = "kx_pat_not-a-real-token-held"
		}
		pr := cl.do(http.MethodGet, "/api/v1/auth/profile", nil, false, pat)
		return statusClass(pr.status) + "=" + whoami(pr) + "/" + cl.probe()
	case symCacheExpire:
		// Stands for the 10s negative-cache tombstone running out (real time
		// the fixed clock never reaches): drop the auth cache entries of every
		// credential the client holds, so the next use takes the slow path.
		for _, ck := range cl.jar {
			customMiddleware.ClearTokenCacheForToken(ck.value)
		}
		customMiddleware.ClearTokenCacheForToken(cl.tpl.opsToken)
		if cl.pat != "" {
			customMiddleware.ClearTokenCacheForToken(cl.pat)
		}
		for _, d := range cl.dead {
			customMiddleware.ClearTokenCacheForToken(d.value)
		}
		return "-/" + cl.probe()
	case symUseDead:
		return cl.useDead()
	}
	r := cl.act(sym)
	return statusClass(r.status) + "/" + cl.probe()
}

// useDead presents every credential the client saw end, once each, on the
// profile route and returns the status classes in the order they died ("none"
// when nothing has died). Run after cache-expire, so a revoke or logout that
// never reached storage shows as 2xx instead of hiding behind the tombstone.
func (cl *fsmClient) useDead() string {
	if len(cl.dead) == 0 {
		return "none"
	}
	outs := make([]string, 0, len(cl.dead))
	for _, d := range cl.dead {
		var r fsmResp
		switch d.kind {
		case "session":
			saved := cl.jar
			cl.jar = map[string]fsmCookie{customMiddleware.SessionCookieName: {value: d.value, path: "/"}}
			r = cl.do(http.MethodGet, "/api/v1/auth/profile", nil, true, "")
			cl.jar = saved
		default:
			r = cl.do(http.MethodGet, "/api/v1/auth/profile", nil, false, d.value)
		}
		outs = append(outs, d.kind+"="+statusClass(r.status))
	}
	return strings.Join(outs, ",")
}

// act performs one state-changing symbol and returns the response of its
// request; the observation is left to the caller.
func (cl *fsmClient) act(sym string) fsmResp {
	// Time moves one TOTP step per MFA attempt and stands still otherwise, so
	// every attempt gets a fresh, unreplayed code while no word can reach an
	// expiry (MFA challenge 5 min, sessions, impersonation): expiries would add
	// an age counter to every state and are out of this model.
	if sym == symMFAOK || sym == symMFAFail {
		cl.clk.Advance(fsmStep)
	}
	var r fsmResp
	challenge := cl.challenge
	if challenge == "" {
		challenge = fsmNoChallenge
	}
	switch sym {
	case symLoginOK:
		r = cl.do(http.MethodPost, "/auth/login", map[string]string{"username": fsmSubject, "password": cl.password}, true, "")
		if ch, _ := r.data()["mfa_challenge"].(string); ch != "" {
			cl.challenge = ch
		}
	case symLoginBad:
		r = cl.do(http.MethodPost, "/auth/login", map[string]string{"username": fsmSubject, "password": "Wrong-Pw-0#Xx0$Yy0"}, true, "")
	case symMFAOK:
		code, err := totp.GenerateCode(cl.tpl.totpSecret, cl.clk.Now())
		if err != nil {
			cl.tb.Fatal(err)
		}
		r = cl.do(http.MethodPost, "/auth/mfa/verify", map[string]string{"mfa_challenge": challenge, "code": code}, true, "")
	case symMFAFail:
		r = cl.do(http.MethodPost, "/auth/mfa/verify", map[string]string{"mfa_challenge": challenge, "code": cl.wrongTOTP()}, true, "")
	case symRefresh:
		r = cl.do(http.MethodPost, "/auth/refresh", nil, true, "")
	case symLogout:
		held := cl.jar[customMiddleware.SessionCookieName].value
		r = cl.do(http.MethodPost, "/auth/logout", nil, true, "")
		if r.status/100 == 2 {
			cl.markDead("session", held)
		}
	case symImpersonate:
		r = cl.do(http.MethodPost, "/api/v1/admin/impersonate", map[string]any{"user_id": cl.tpl.bobID}, true, "")
	case symRestore:
		r = cl.do(http.MethodPost, "/api/v1/auth/end-impersonation", nil, true, "")
	case symForcedReset:
		r = cl.do(http.MethodPost, fmt.Sprintf("/api/v1/users/%d/require-password-reset", cl.tpl.subjectID), nil, false, cl.tpl.opsToken)
	case symChangePassword:
		next := fmt.Sprintf("Fsm-Rotated-Pw-%d#Qz$Wk", cl.pwSeq+1) // policy: 16+ chars
		r = cl.do(http.MethodPost, "/api/v1/auth/change-password", map[string]string{"current_password": cl.password, "new_password": next}, true, "")
		if r.status/100 == 2 {
			cl.pwSeq++
			cl.password = next
		}
	case symPATCreate:
		r = cl.do(http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": fmt.Sprintf("fsm-%d", cl.reqSeq)}, true, "")
		if r.status/100 == 2 {
			cl.pat, _ = r.data()["token"].(string)
			if pat, ok := r.data()["pat"].(map[string]any); ok {
				if id, ok := pat["id"].(float64); ok {
					cl.patID = uint(id)
				}
			}
		}
	case symPATRevoke:
		id := cl.patID
		if id == 0 {
			id = 999999
		}
		r = cl.do(http.MethodDelete, fmt.Sprintf("/api/v1/auth/tokens/%d", id), nil, true, "")
		if r.status/100 == 2 && cl.patID != 0 {
			cl.markDead("pat", cl.pat)
		}
	case symSuspend:
		r = cl.do(http.MethodPost, fmt.Sprintf("/api/v1/users/%d/suspend", cl.tpl.subjectID), nil, false, cl.tpl.opsToken)
	case symListTokens:
		// A gated read the setup gate refuses to a restricted session.
		r = cl.do(http.MethodGet, "/api/v1/auth/tokens", nil, true, "")
	case symReactivate:
		r = cl.do(http.MethodPost, fmt.Sprintf("/api/v1/users/%d/reactivate", cl.tpl.subjectID), nil, false, cl.tpl.opsToken)
	default:
		cl.tb.Fatalf("unknown symbol %q", sym)
	}
	return r
}

// authFSMSUL runs each query against a fresh server restored from tpl. Every
// query starts its fake clock at the same instant t0, so a word's outputs do
// not depend on when it runs.
func authFSMSUL(tb testing.TB, tpl *fsmTemplate, t0 time.Time) mealy.SUL {
	return mealy.SULFunc(func(word []int) ([]string, error) {
		cl := newFSMClient(tb, tpl, t0)
		defer cl.closeDB()
		outs := make([]string, len(word))
		for i, a := range word {
			outs[i] = cl.step(authFSMReplayInputs[a])
		}
		return outs, nil
	})
}

// quietLogs silences the standard logger for the duration of a learning run:
// thousands of resets would otherwise flood the test output.
func quietLogs(t *testing.T) {
	prev := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prev) })
}

func fsmSetup(t *testing.T) (*fsmTemplate, time.Time) {
	t.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	quietLogs(t)
	tpl := buildFSMTemplate(t)
	// One TOTP step boundary after now: every query's clock starts here.
	return tpl, time.Now().UTC().Truncate(fsmStep).Add(fsmStep)
}

// TestAuthFSM_Replay runs one word (KEYORIX_AUTH_FSM_REPLAY, symbol names
// separated by spaces) twice against fresh servers and prints the outputs, so
// a reported difference can be reproduced by hand.
func TestAuthFSM_Replay(t *testing.T) {
	w := os.Getenv("KEYORIX_AUTH_FSM_REPLAY")
	if w == "" {
		t.Skip("KEYORIX_AUTH_FSM_REPLAY not set: replay of one reported word on demand")
	}
	word, err := mealy.ParseWord(authFSMReplayInputs, w)
	if err != nil {
		t.Fatal(err)
	}
	tpl, t0 := fsmSetup(t)
	sul := authFSMSUL(t, tpl, t0)
	for run := range 2 {
		outs, _ := sul.Query(word)
		for i, a := range word {
			t.Logf("run %d  %-16s %s", run+1, authFSMReplayInputs[a], outs[i])
		}
	}
}

// authFSMClassify: an output starting with "2" is an accepted step.
func authFSMClassify(intended, learned string) mealy.Kind {
	ok := func(s string) bool { return strings.HasPrefix(s, "2") }
	switch {
	case !ok(intended) && ok(learned):
		return mealy.ExtraTransition
	case ok(intended) && !ok(learned):
		return mealy.MissingTransition
	}
	return mealy.DifferentOutput
}

// authFSMSeeds are the hand-written flows every equivalence check replays
// first: the lifecycle paths the design documents describe.
var authFSMSeeds = []string{
	"login-ok mfa-ok refresh logout refresh",
	"login-ok mfa-fail mfa-ok",
	"login-bad login-bad login-bad login-ok",
	"login-ok mfa-ok impersonate pat-create restore pat-create use-pat pat-revoke use-pat",
	"login-ok mfa-ok forced-reset impersonate change-password login-ok mfa-ok refresh",
	"login-ok mfa-ok impersonate logout restore",
	"login-ok mfa-ok pat-create forced-reset use-pat change-password use-pat",
}

func TestAuthFSM_IntendedModelWellFormed(t *testing.T) {
	for _, m := range []*mealy.Machine{intendedAuthFSM(), reviewedAuthFSM()} {
		if err := m.Validate(); err != nil {
			t.Fatal(err)
		}
		for s := range m.NumStates() {
			for a := range m.Inputs {
				if m.Source[s][a] == "" {
					t.Errorf("%s %s has no source", m.StateName(s), m.Inputs[a])
				}
			}
		}
	}
	for _, w := range authFSMSeeds {
		if _, err := mealy.ParseWord(authFSMInputs, w); err != nil {
			t.Errorf("seed %q: %v", w, err)
		}
	}
}

// TestAuthFSM_SULDeterministic is the always-on smoke test of the adapter:
// every seed flow, run twice on fresh servers, answers identically. A
// failure means the learner's premise (reset = fresh state, pinned clock and
// limits) no longer holds.
func TestAuthFSM_SULDeterministic(t *testing.T) {
	tpl, t0 := fsmSetup(t)
	sul := authFSMSUL(t, tpl, t0)
	for _, w := range authFSMSeeds {
		word, _ := mealy.ParseWord(authFSMInputs, w)
		a, _ := sul.Query(word)
		b, _ := sul.Query(word)
		if strings.Join(a, " ") != strings.Join(b, " ") {
			t.Errorf("%q answered differently:\n%v\n%v", w, a, b)
		}
	}
}

// learnAuthFSM runs the learner over the auth API, shared by the learn and
// the snapshot tests. KEYORIX_AUTH_FSM_SEED and KEYORIX_AUTH_FSM_MAX_QUERIES
// override the defaults; the wall-clock cap is 10 minutes or the test
// deadline, whichever is earlier.
func learnAuthFSM(t *testing.T) (res *mealy.Result, seed uint64, maxQ int) {
	t.Helper()
	seed, maxQ = 1, 60000
	if v := os.Getenv("KEYORIX_AUTH_FSM_SEED"); v != "" {
		if _, err := fmt.Sscan(v, &seed); err != nil {
			t.Fatalf("KEYORIX_AUTH_FSM_SEED: %v", err)
		}
	}
	if v := os.Getenv("KEYORIX_AUTH_FSM_MAX_QUERIES"); v != "" {
		if _, err := fmt.Sscan(v, &maxQ); err != nil {
			t.Fatalf("KEYORIX_AUTH_FSM_MAX_QUERIES: %v", err)
		}
	}
	deadline := time.Now().Add(10 * time.Minute)
	if d, ok := t.Deadline(); ok && d.Add(-30*time.Second).Before(deadline) {
		deadline = d.Add(-30 * time.Second)
	}
	tpl, t0 := fsmSetup(t)
	var seeds [][]int
	for _, w := range authFSMSeeds {
		word, _ := mealy.ParseWord(authFSMInputs, w)
		seeds = append(seeds, word)
	}
	res, err := mealy.Learn(authFSMSUL(t, tpl, t0), authFSMInputs, mealy.Config{
		Budget:       mealy.Budget{MaxQueries: maxQ, Deadline: deadline},
		RecheckEvery: 200,
		Eq:           mealy.EqConfig{Seed: seed, RandomWalks: 2000, MaxWalkLen: 8, SeedWords: seeds, Reference: intendedAuthFSM()},
	})
	if err != nil {
		t.Fatalf("learn: %v", err)
	}
	return res, seed, maxQ
}

// TestAuthFSM_Learn learns the implemented machine and writes the diff
// against the intended one. It is on demand (KEYORIX_AUTH_FSM_LEARN=1): a run
// takes minutes. KEYORIX_AUTH_FSM_REPORT names the report file (default: the
// test's temp dir, logged); KEYORIX_AUTH_FSM_SEED and
// KEYORIX_AUTH_FSM_MAX_QUERIES override the defaults. The wall-clock cap is
// 10 minutes or the test deadline, whichever is earlier.
func TestAuthFSM_Learn(t *testing.T) {
	if os.Getenv("KEYORIX_AUTH_FSM_LEARN") != "1" {
		t.Skip("KEYORIX_AUTH_FSM_LEARN=1 not set: the full learn takes minutes (docs/fuzzing/auth-fsm-learn.md)")
	}
	res, seed, maxQ := learnAuthFSM(t)
	intended := intendedAuthFSM()
	diffs, err := mealy.Diff(res.Hypothesis, intended, authFSMClassify)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# AUTH-FSM-LEARN-1 report (seed %d, max queries %d)\n\n", seed, maxQ)
	if err := mealy.WriteDiff(&b, res, intended, diffs, authFSMTriage); err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("KEYORIX_AUTH_FSM_REPORT")
	if path == "" {
		path = filepath.Join(t.TempDir(), "auth-fsm-report.txt")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	// The residual report diffs against the reviewed model: only what the
	// review has not explained.
	reviewed := reviewedAuthFSM()
	residual, err := mealy.Diff(res.Hypothesis, reviewed, authFSMClassify)
	if err != nil {
		t.Fatal(err)
	}
	var rb strings.Builder
	fmt.Fprintf(&rb, "# AUTH-FSM-LEARN-1 residual report against the reviewed model (seed %d)\n\n", seed)
	if err := mealy.WriteDiff(&rb, res, reviewed, residual, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".residual", []byte(rb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var st strings.Builder
	_ = mealy.WriteStats(&st, res.Stats)
	t.Logf("report: %s (+.residual)\nlearned %d states, %d differences (%d not explained by the review), complete=%v %s\n%s",
		path, res.Hypothesis.NumStates(), len(diffs), len(residual), res.Complete, res.StopReason, st.String())
}
