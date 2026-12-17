// federated_login_fuzz_test.go -- EHAND1: FuzzFederatedLoginHandlers drives the
// HTTP glue of federated login (saml.go BeginSAML/CompleteSAML, sso.go
// BeginSSO/CompleteSSO, webauthn.go login begin/finish and passwordless
// begin/finish) through a chi router that mounts them on their production
// paths, over the real KeyorixCore on SQLite. The IdP side is a stub
// (core.SAMLAuthn) or a local OAuth token endpoint with a real RSA-signed
// id_token, so a login CAN succeed and the success oracles are not vacuous.
//
// Oracles (all judged against the harness's own model of the request, never
// against the handler's reading of it):
//
//	F1 session cookie <=> a session row was minted by this request, and a cookie
//	   only ever rides a 302 whose fragment carries no error
//	F2 cookie attributes: HttpOnly, SameSite=Lax, Path=/, Secure when TLS is on
//	F3 Location of a callback is the operator completion URL; its fragment keys
//	   are a closed set; return_to is a same-origin path (own checker: leading
//	   slash, no "//", no backslash, no control byte, WHATWG-normalised form
//	   resolves on-origin) and equals what the begin request supplied
//	F4 the stored login state's ReturnTo is "" or safe (begin handlers)
//	F5 no response byte echoes a request value (canary) or stub-internal error text
//	F6 status classes: callbacks answer 302/400/404/405, never 5xx or 200; webauthn
//	   refusals 400/401/404/405/429/501, never 200 on a refusal, never 5xx
//	F7 a login-budget reservation (the first core touch after parsing) happens only
//	   for a request the model says is well-formed (single JSON value, <=64 KiB,
//	   credential parses); a callback reaches the token endpoint only with a real
//	   state and a code
//	F8 success is expected exactly when the model says so (anti-vacuity)
//
// NOT verified: the OIDC/SAML cryptographic checks (own targets), cookie
// delivery over a real browser, the production-only global MaxBodyBytesFor
// middleware (the router here mounts the handlers without it, so the handler's
// own caps are what is tested), TLS-terminating-proxy header handling.
package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
	samlpkg "github.com/keyorixhq/keyorix/internal/saml"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
	"gorm.io/gorm/logger"
)

const (
	fedCanary   = "kxcanary"
	fedInternal = "kx-stub-internal"
	fedComplete = "https://app.example/auth/sso/complete"
)

// fedMutation names a deliberate defect applied to the recorded handler
// response by fedEnv.corrupt, for the red proofs (never set outside them).
type fedMutation struct {
	cookieOnError bool // pretend the handler set a session cookie on an error redirect
	leakCanary    bool // pretend the response body echoed the canary
	openRedirect  bool // pretend the fragment return_to was an off-origin value
	status500     bool // pretend an error mapped to 500
	dropHTTPOnly  bool // pretend the cookie lost HttpOnly
}

type fedSAML struct {
	mu    sync.Mutex
	relay string
}

func (s *fedSAML) Metadata() ([]byte, error) { return []byte("<EntityDescriptor/>"), nil }
func (s *fedSAML) AuthnRequest(relay string) (string, string, error) {
	s.mu.Lock()
	s.relay = relay
	s.mu.Unlock()
	return "https://idp.example/sso?x=1", "req-fed", nil
}
func (s *fedSAML) ParseResponse(r *http.Request, _ []string) (*samlpkg.AssertionInfo, error) {
	if r.PostFormValue("SAMLResponse") == "valid" {
		return &samlpkg.AssertionInfo{Subject: "sub-fed", Email: "fed@example.com", Name: "Fed"}, nil
	}
	return nil, fmt.Errorf("%s: assertion rejected by library", fedInternal)
}

type fedEnv struct {
	db      *gorm.DB
	saml    *fedSAML
	router  http.Handler
	tlsRtr  http.Handler
	ipSeq   atomic.Uint64
	mut     fedMutation
	key     *rsa.PrivateKey
	nonce   atomic.Value // string
	tokHits atomic.Int64
	oidcP   *core.SSOProvider
}

func newFedEnv(tb testing.TB) *fedEnv {
	tb.Helper()
	// Built on the OUTER tb (the *testing.F): a fixture owned by the first
	// subtest's *testing.T is closed when that subtest ends. The schema list is
	// the one freshCoreS12WithAdmin migrates (handlers_s12_test.go).
	if err := i18n.InitializeForTesting(); err != nil {
		tb.Fatal(err)
	}
	db := sqlitetest.OpenWithDialector(tb, "kxfed_", sqlite.Open, &gorm.Config{Logger: logger.Discard})
	if err := db.AutoMigrate(
		&models.User{}, &models.Role{}, &models.UserRole{}, &models.Permission{},
		&models.RolePermission{}, &models.Group{}, &models.UserGroup{}, &models.GroupRole{},
		&models.Project{}, &models.Environment{}, &models.SecretNode{},
		&models.AuditEvent{}, &models.AnomalyAlert{}, &models.LoginAttempt{},
		&models.WebAuthnCredential{}, &models.WebAuthnSession{},
		&models.Session{}, &models.SetupToken{}, &models.MFAChallenge{}, &models.SSOLoginState{},
		&models.MFASecret{}, &models.MFARecoveryCode{}, &models.IdentityProvider{}, &models.ExternalIdentity{},
		&models.PersonalAccessToken{}, &models.MFAStepUpGrant{}, &models.SchedulerLockLease{},
		&models.SystemMetadata{}, &models.PasswordHistory{}, &models.RecoveryKeyRecord{},
	); err != nil {
		tb.Fatal(err)
	}
	cs := core.NewKeyorixCore(store.NewLocalStorage(db))
	rn, err := identity.NewFoldedName("system_viewer")
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := cs.Storage().CreateRole(context.Background(), rn, "baseline read-only role"); err != nil {
		tb.Fatal(err)
	}
	e := &fedEnv{db: db, saml: &fedSAML{}}
	e.key, err = rsa.GenerateKey(rand.Reader, 2048) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key -- throwaway fuzz-harness IdP key, never leaves the test process
	if err != nil {
		tb.Fatal(err)
	}
	e.nonce.Store("")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.tokHits.Add(1)
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": "https://idp.test.example", "aud": "cid", "sub": "oidc-sub-fed",
			"email": "oidcfed@example.com", "email_verified": true,
			"nonce": e.nonce.Load().(string), "exp": time.Now().Add(time.Hour).Unix(),
		})
		tok.Header["kid"] = "kid-1"
		signed, _ := tok.SignedString(e.key)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, signed)
	}))
	tb.Cleanup(ts.Close)
	e.oidcP = &core.SSOProvider{
		Name: "oidc", Issuer: "https://idp.test.example", ClientID: "cid", CompleteURL: fedComplete,
		HTTPClient: &http.Client{}, AutoProvision: true,
		OAuth: &oauth2.Config{
			ClientID:    "cid",
			Endpoint:    oauth2.Endpoint{AuthURL: "https://idp.test.example/authorize", TokenURL: ts.URL},
			RedirectURL: "https://app.example/auth/sso/oidc/callback",
			Scopes:      []string{"openid", "email"},
		},
	}
	cs.SetSSOProviders(map[string]*core.SSOProvider{
		"oidc": e.oidcP,
		"corp": {Name: "corp", Type: "saml", SAML: e.saml, CompleteURL: fedComplete, AutoProvision: true},
	}, fedJWKS{&e.key.PublicKey})
	mount := func(h *AuthHandler) http.Handler {
		r := chi.NewRouter()
		r.Get("/auth/sso/{provider}/login", h.BeginSSO)
		r.Get("/auth/sso/{provider}/callback", h.CompleteSSO)
		r.Get("/auth/saml/{provider}/login", h.BeginSAML)
		r.Post("/auth/saml/{provider}/acs", h.CompleteSAML)
		r.Post("/auth/webauthn/login/begin", h.BeginWebAuthnLogin)
		r.Post("/auth/webauthn/login/finish", h.FinishWebAuthnLogin)
		r.Post("/auth/webauthn/passwordless/begin", h.BeginWebAuthnPasswordlessLogin)
		r.Post("/auth/webauthn/passwordless/finish", h.FinishWebAuthnPasswordlessLogin)
		return r
	}
	e.router = mount(NewAuthHandler(cs, false))
	e.tlsRtr = mount(NewAuthHandler(cs, true))
	return e
}

type fedJWKS struct{ k *rsa.PublicKey }

func (j fedJWKS) Key(_ context.Context, _, _ string) (any, error) { return j.k, nil }

func (e *fedEnv) count(m any) int64 {
	var n int64
	e.db.Model(m).Count(&n)
	return n
}

// minted is how many sessions the request created, judged without trusting
// the cookie: a cookie counts only if a session row holds its SHA-256 (the
// store keeps the hash, models.Session.SessionToken); with no cookie, any new
// row counts. A repeat login for the same user rotates rather than adds a row,
// so a row-count delta alone would miss it.
func (e *fedEnv) minted(before int64, res fedResult) int64 {
	if sc := res.session(); sc != nil {
		sum := sha256.Sum256([]byte(sc.Value))
		var n int64
		e.db.Model(&models.Session{}).Where("session_token = ?", hex.EncodeToString(sum[:])).Count(&n)
		return n
	}
	return e.count(&models.Session{}) - before
}

// attempts counts the login-budget rows stored for one client address.
func (e *fedEnv) attempts(addr string) int64 {
	var n int64
	e.db.Model(&models.LoginAttempt{}).Where("ip = ?", core.CanonicalIP(addr)).Count(&n)
	return n
}

// corrupt is the red-proof wrapper: it damages the handler's recorded response
// the way the named defect would, so the oracles are watched failing on real
// recorded output. e.mut is zero in every fuzz and control run.
func (e *fedEnv) corrupt(w *httptest.ResponseRecorder) {
	m := e.mut
	if m.cookieOnError && w.Code == http.StatusFound && strings.Contains(w.Header().Get("Location"), "error=") {
		http.SetCookie(w, &http.Cookie{Name: "session_token", Value: "forged", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}) // nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure -- injected-defect cookie for the F1 red proof, httptest recorder only
	}
	if m.leakCanary {
		w.Body.WriteString(fedCanary)
	}
	if m.status500 && w.Code == http.StatusBadRequest {
		w.Code = http.StatusInternalServerError
	}
	if m.openRedirect && strings.Contains(w.Header().Get("Location"), "return_to=") {
		w.Header().Set("Location", fedComplete+"#return_to="+url.QueryEscape("//evil.example"))
	}
	if m.dropHTTPOnly {
		hs := w.Header().Values("Set-Cookie")
		w.Header().Del("Set-Cookie")
		for _, c := range hs {
			w.Header().Add("Set-Cookie", strings.ReplaceAll(c, "; HttpOnly", ""))
		}
	}
}

// ---- own checkers (independent of rules.SanitizeReturnTo) -----------------

// fedSafeReturnTo is the harness's definition of "stays in the app": a path
// with exactly one leading slash and nothing a browser could read as a host.
func fedSafeReturnTo(s string) bool {
	if s == "" {
		return true
	}
	if s[0] != '/' || strings.HasPrefix(s, "//") {
		return false
	}
	if strings.ContainsRune(s, '\\') {
		return false
	}
	// A C0 byte in the fragment is percent-encoded by browsers and never names a
	// host; production (url.Parse) rejects control bytes only before '#'.
	pre, _, _ := strings.Cut(s, "#")
	for _, c := range []byte(pre) {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	base, _ := url.Parse(fedComplete)
	forms := []string{s}
	// WHATWG: tab/newline removed, backslash is a slash, leading C0/space trimmed.
	n := strings.NewReplacer("\t", "", "\n", "", "\r", "", "\\", "/").Replace(strings.Trim(s, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f "))
	forms = append(forms, n)
	for _, f := range forms {
		if strings.HasPrefix(f, "//") {
			return false
		}
		ref, err := url.Parse(f)
		if err != nil {
			return false
		}
		res := base.ResolveReference(ref)
		if res.Scheme != base.Scheme || res.Host != base.Host {
			return false
		}
	}
	return true
}

type fedResult struct {
	code    int
	loc     string
	body    string
	cookies []*http.Cookie
	hdr     http.Header
}

func (e *fedEnv) do(h http.Handler, r *http.Request) fedResult {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	e.corrupt(w) // red-proof wrapper: a no-op unless e.mut is set
	// live header map, not w.Result(): Result() snapshots headers at WriteHeader
	// and would hide the red-proof wrapper's edits.
	hdr := w.Header()
	cookies := (&http.Response{Header: hdr}).Cookies()
	return fedResult{code: w.Code, loc: hdr.Get("Location"), body: w.Body.String(), cookies: cookies, hdr: hdr}
}

func (r fedResult) session() *http.Cookie {
	for _, c := range r.cookies {
		if c.Name == "session_token" || c.Name == "kx_session" {
			return c
		}
	}
	return nil
}

// fedViolations judges one response. sessionsDelta is the number of session
// rows this request minted. tls is whether the TLS handler was driven.
func fedViolations(res fedResult, sessionsDelta int64, tls bool, allowReturnTo string) []string {
	var v []string
	if res.code >= 500 && res.code != http.StatusNotImplemented {
		v = append(v, fmt.Sprintf("F6 5xx (%d) for client-controlled input", res.code))
	}
	sc := res.session()
	// F1
	if (sc != nil) != (sessionsDelta > 0) {
		v = append(v, fmt.Sprintf("F1 cookie=%v but sessionsMinted=%d (code %d)", sc != nil, sessionsDelta, res.code))
	}
	var frag url.Values
	if res.loc != "" {
		if i := strings.Index(res.loc, "#"); i >= 0 {
			frag, _ = url.ParseQuery(res.loc[i+1:])
		}
	}
	if sc != nil {
		if res.code != http.StatusFound && res.code != http.StatusOK {
			v = append(v, fmt.Sprintf("F1 session cookie on status %d", res.code))
		}
		if frag.Get("error") != "" {
			v = append(v, "F1 session cookie on a redirect carrying error=")
		}
		// F2
		if !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" || (tls && !sc.Secure) {
			v = append(v, fmt.Sprintf("F2 cookie attributes httpOnly=%v sameSite=%v path=%q secure=%v tls=%v", sc.HttpOnly, sc.SameSite, sc.Path, sc.Secure, tls))
		}
	}
	// F3
	if res.loc != "" && strings.HasPrefix(res.loc, fedComplete) {
		if !strings.HasPrefix(res.loc, fedComplete+"#") {
			v = append(v, "F3 completion Location not <complete>#fragment")
		}
		for k := range frag {
			switch k {
			case "error", "expires_at", "absolute_expires_at", "return_to":
			default:
				v = append(v, "F3 unexpected fragment key "+k)
			}
		}
		if rt, ok := frag["return_to"]; ok {
			if !fedSafeReturnTo(rt[0]) {
				v = append(v, "F3 OPEN-REDIRECT fragment return_to is not a same-origin path")
			}
			if rt[0] != allowReturnTo {
				v = append(v, "F3 fragment return_to differs from what the begin request supplied")
			}
		}
	}
	// F5
	all := res.body + res.loc + fmt.Sprint(res.hdr)
	if strings.Contains(strings.ToLower(all), fedInternal) {
		v = append(v, "F5 stub-internal error text reached the client")
	}
	allNoRT := all
	if rt := frag.Get("return_to"); rt != "" {
		allNoRT = strings.ReplaceAll(allNoRT, url.QueryEscape(rt), "")
		allNoRT = strings.ReplaceAll(allNoRT, rt, "")
	}
	if strings.Contains(strings.ToLower(allNoRT), fedCanary) {
		v = append(v, "F5 a request value (canary) is echoed in the response")
	}
	return v
}

// ---- request construction ---------------------------------------------------

func (e *fedEnv) ip() string {
	n := e.ipSeq.Add(1)
	return fmt.Sprintf("10.%d.%d.%d:4000", (n>>16)&255, (n>>8)&255, n&255)
}

func fedQuery(pairs ...string) string {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	return v.Encode()
}

// fedFlow is one fuzz case's inputs.
type fedFlow struct {
	scen, shape, ctype, flags uint8
	p1, p2, p3                string
	raw                       []byte
}

// fedAssertion is a structurally valid assertion credential for no registered
// key: it parses, so the request reaches the core.
func fedAssertion() string {
	b64 := base64.RawURLEncoding.EncodeToString
	ad := make([]byte, 37)
	cd := `{"type":"webauthn.get","challenge":"AAAA","origin":"https://app.example"}`
	return fmt.Sprintf(`{"id":"AAAA","rawId":"AAAA","type":"public-key","response":{"authenticatorData":%q,"clientDataJSON":%q,"signature":%q,"userHandle":""}}`,
		b64(ad), b64([]byte(cd)), b64([]byte("sig")))
}

// fedModelReach is the harness's reading of "this body is a well-formed
// request for a webauthn finish/begin handler": one JSON object, <=64 KiB,
// nothing but whitespace after it (strict), and (finish) a credential that
// the library parses.
func fedModelReach(body []byte, finish bool) (reach bool, tag string) {
	oversize := len(body) > 64*1024
	if oversize {
		body = body[:64*1024] // what the handler's size cap lets the decoder see
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	var obj struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := dec.Decode(&obj); err != nil {
		return false, ""
	}
	trailing := false
	if _, err := dec.Token(); err != io.EOF {
		trailing = true // anything but whitespace after the first value
	}
	if finish {
		if len(obj.Credential) == 0 {
			return false, ""
		}
		if _, err := protocol.ParseCredentialRequestResponseBytes(obj.Credential); err != nil {
			return false, ""
		}
	}
	switch {
	case trailing:
		return false, "trailing-data"
	case oversize:
		return false, "oversize-tail"
	}
	return true, ""
}

func (e *fedEnv) runFlow(t testing.TB, f fedFlow, m fedMutation) []string {
	e.mut = m
	defer func() { e.mut = fedMutation{} }()
	switch f.scen % 4 {
	case 0:
		return e.flowSAML(t, f, m)
	case 1:
		return e.flowOIDC(t, f, m)
	default:
		return e.flowWebAuthn(t, f, m)
	}
}

func fedPick(s string, n uint8) string {
	switch n % 4 {
	case 0:
		return s
	case 1:
		return fedCanary + s
	case 2:
		return ""
	}
	return strings.Repeat("A", 70000)
}

func (e *fedEnv) begin(h http.Handler, path string, f fedFlow, ip string) (fedResult, string) {
	rt := f.p1
	qs := fedQuery("return_to", rt)
	if f.flags&1 != 0 {
		qs = fedQuery("return_to", rt, "return_to", "/other")
	}
	if f.flags&2 != 0 {
		qs = fedQuery("return_to", "/first", "return_to", rt)
		rt = "/first"
	}
	r := httptest.NewRequest(http.MethodGet, path+"?"+qs, nil)
	r.RemoteAddr = ip
	return e.do(h, r), rt
}

func (e *fedEnv) handler(f fedFlow) (http.Handler, bool) {
	if f.flags&0x80 != 0 {
		return e.tlsRtr, true
	}
	return e.router, false
}

func (e *fedEnv) flowSAML(t testing.TB, f fedFlow, m fedMutation) []string {
	h, tls := e.handler(f)
	ip := e.ip()
	var viol []string
	nStates := e.count(&models.SSOLoginState{})
	br, suppliedRT := e.begin(h, "/auth/saml/corp/login", f, ip)
	if br.code != http.StatusFound && br.code != http.StatusBadRequest {
		viol = append(viol, fmt.Sprintf("F6 SAML begin status %d", br.code))
	}
	if br.session() != nil {
		viol = append(viol, "F1 session cookie on SAML begin")
	}
	var storedRT string
	if br.code == http.StatusFound {
		var row models.SSOLoginState
		e.db.Order("id desc").First(&row)
		storedRT = row.ReturnTo
		if e.count(&models.SSOLoginState{}) != nStates+1 {
			viol = append(viol, "SAML begin did not store exactly one login state")
		}
		if !fedSafeReturnTo(storedRT) {
			viol = append(viol, "F4 OPEN-REDIRECT stored login-state ReturnTo is unsafe: begin accepted a non-same-origin value")
		}
		if storedRT != "" && storedRT != suppliedRT {
			viol = append(viol, "F4 stored ReturnTo is not the supplied one")
		}
	}
	e.saml.mu.Lock()
	state := e.saml.relay
	e.saml.mu.Unlock()
	if br.code != http.StatusFound {
		return viol
	}
	// ACS request shape
	relays := [][]string{{state}, {fedPick(f.p2, 1), state}, {state, fedPick(f.p2, 1)}, {fedPick(f.p2, 1)}, {}}[f.shape%5]
	resps := [][]string{{"valid"}, {"valid", fedPick(f.p3, 1)}, {fedPick(f.p3, 1), "valid"}, {fedPick(f.p3, 1)}, {}}[(f.shape/5)%5]
	provider := []string{"corp", "corp", "Corp", "oidc", "nope"}[(f.shape/25)%5]
	method := http.MethodPost
	if f.flags&4 != 0 {
		method = http.MethodGet
	}
	vals := url.Values{}
	for _, s := range relays {
		vals.Add("RelayState", s)
	}
	for _, s := range resps {
		vals.Add("SAMLResponse", s)
	}
	if f.flags&8 != 0 {
		vals.Add("pad", strings.Repeat("B", 1<<20))
	}
	body := vals.Encode()
	if f.flags&16 != 0 && len(f.raw) > 0 { // malformed raw tail
		body += "&" + string(f.raw)
	}
	ctype := []string{"application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=utf-8", "application/json", "", "multipart/form-data; boundary=x"}[f.ctype%5]
	r := httptest.NewRequest(method, "/auth/saml/"+provider+"/acs", strings.NewReader(body))
	if f.flags&32 != 0 { // RelayState only in the query string
		r = httptest.NewRequest(method, "/auth/saml/"+provider+"/acs?"+fedQuery("RelayState", state, "SAMLResponse", "valid"), strings.NewReader(""))
	}
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	r.RemoteAddr = ip
	before := e.count(&models.Session{})
	res := e.do(h, r)
	minted := e.minted(before, res)
	allowRT := storedRT
	viol = append(viol, fedViolations(res, minted, tls, allowRT)...)
	if res.code != http.StatusFound && res.code != http.StatusBadRequest && res.code != http.StatusNotFound && res.code != http.StatusMethodNotAllowed {
		viol = append(viol, fmt.Sprintf("F6 ACS status %d", res.code))
	}
	// F8: the model
	clean := f.flags&16 == 0 || len(f.raw) == 0
	expectOK := clean && method == http.MethodPost && provider == "corp" && f.flags&32 == 0 &&
		(f.ctype%5 == 0 || f.ctype%5 == 1) && len(relays) > 0 && relays[0] == state && len(resps) > 0 && resps[0] == "valid"
	if clean && f.flags&32 == 0 && (minted > 0) != expectOK {
		viol = append(viol, fmt.Sprintf("F8 session minted=%d but the model expects success=%v", minted, expectOK))
	}
	if !expectOK && minted > 0 && f.flags&16 == 0 {
		viol = append(viol, "F1 login succeeded for a request the model refuses")
	}
	return viol
}

func (e *fedEnv) flowOIDC(t testing.TB, f fedFlow, m fedMutation) []string {
	h, tls := e.handler(f)
	ip := e.ip()
	var viol []string
	br, suppliedRT := e.begin(h, "/auth/sso/oidc/login", f, ip)
	if br.code != http.StatusFound && br.code != http.StatusBadRequest {
		viol = append(viol, fmt.Sprintf("F6 OIDC begin status %d", br.code))
	}
	if br.code != http.StatusFound {
		return viol
	}
	au, _ := url.Parse(br.loc)
	state, nonce := au.Query().Get("state"), au.Query().Get("nonce")
	e.nonce.Store(nonce)
	var row models.SSOLoginState
	e.db.Order("id desc").First(&row)
	if !fedSafeReturnTo(row.ReturnTo) {
		viol = append(viol, "F4 OPEN-REDIRECT stored login-state ReturnTo is unsafe: begin accepted a non-same-origin value")
	}
	if row.ReturnTo != "" && row.ReturnTo != suppliedRT {
		viol = append(viol, "F4 stored ReturnTo is not the supplied one")
	}
	states := [][]string{{state}, {fedPick(f.p2, 1), state}, {state, fedPick(f.p2, 1)}, {fedPick(f.p2, 1)}, {""}}[f.shape%5]
	codes := [][]string{{"authcode"}, {""}, {"authcode", fedPick(f.p3, 1)}, {fedPick(f.p3, 1)}}[(f.shape/5)%4]
	errs := [][]string{nil, nil, {"access_denied"}, {fedPick(f.p3, 1)}}[(f.shape/20)%4]
	provider := []string{"oidc", "oidc", "OIDC", "corp", "nope"}[(f.shape/80)%5]
	pairs := []string{}
	for _, s := range states {
		pairs = append(pairs, "state", s)
	}
	for _, s := range codes {
		pairs = append(pairs, "code", s)
	}
	for _, s := range errs {
		pairs = append(pairs, "error", s)
	}
	method := http.MethodGet
	if f.flags&4 != 0 {
		method = http.MethodPost
	}
	r := httptest.NewRequest(method, "/auth/sso/"+provider+"/callback?"+fedQuery(pairs...), nil)
	r.RemoteAddr = ip
	before, hits := e.count(&models.Session{}), e.tokHits.Load()
	res := e.do(h, r)
	minted, dh := e.minted(before, res), e.tokHits.Load()-hits
	viol = append(viol, fedViolations(res, minted, tls, row.ReturnTo)...)
	if res.code != http.StatusFound && res.code != http.StatusBadRequest && res.code != http.StatusNotFound && res.code != http.StatusMethodNotAllowed {
		viol = append(viol, fmt.Sprintf("F6 callback status %d", res.code))
	}
	// F7: token endpoint only with a real state and a non-empty code, no error param
	if dh > 0 && (states[0] != state || codes[0] == "" || len(errs) > 0 && errs[0] != "") {
		viol = append(viol, fmt.Sprintf("F7 token endpoint reached (%d) for a request with realState=%v code=%q error=%v", dh, states[0] == state, codes[0], errs))
	}
	expectOK := method == http.MethodGet && provider == "oidc" && states[0] == state && codes[0] != "" && (len(errs) == 0 || errs[0] == "")
	if (minted > 0) != expectOK {
		viol = append(viol, fmt.Sprintf("F8 session minted=%d but the model expects success=%v", minted, expectOK))
	}
	return viol
}

func (e *fedEnv) flowWebAuthn(t testing.TB, f fedFlow, m fedMutation) []string {
	h, tls := e.handler(f)
	ip := e.ip()
	path := []string{"/auth/webauthn/login/begin", "/auth/webauthn/login/finish", "/auth/webauthn/passwordless/begin", "/auth/webauthn/passwordless/finish"}[f.shape%4]
	finish := strings.HasSuffix(path, "finish")
	cred := []string{fedAssertion(), `{"type":"public-key","id":"garbage"}`, `null`, `""`, string(f.raw), fedAssertion()}[(f.shape/4)%6]
	var body string
	switch (f.shape / 24) % 6 {
	case 0:
		body = fmt.Sprintf(`{"mfa_challenge":%q,"webauthn_session":%q,"credential":%s}`, fedPick(f.p2, 1), fedPick(f.p3, 1), cred)
	case 1:
		body = fmt.Sprintf(`{"mfa_challenge":%q,"webauthn_session":%q,"credential":%s} %s`, f.p2, f.p3, cred, fedPick(f.p1, 1)) // trailing data
	case 2:
		body = fmt.Sprintf(`{"mfa_challenge":%q,"webauthn_session":%q,"credential":%s}`, f.p2, f.p3, cred) + strings.Repeat(" ", 70000)
	case 3:
		body = fmt.Sprintf(`{"credential":%s,"credential":%s,"webauthn_session":"x","Credential":%s}`, cred, fedAssertion(), cred)
	case 4:
		body = string(f.raw)
	case 5:
		body = strings.Repeat(" ", 65536) + fmt.Sprintf(`{"credential":%s}`, cred)
	}
	method := http.MethodPost
	if f.flags&4 != 0 {
		method = http.MethodGet
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if ct := []string{"application/json", "", "text/plain", "application/x-www-form-urlencoded"}[f.ctype%4]; ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	r.RemoteAddr = ip
	bSess, bAtt := e.count(&models.Session{}), e.attempts(ip)
	res := e.do(h, r)
	minted, reserved := e.minted(bSess, res), e.attempts(ip)-bAtt
	viol := fedViolations(res, minted, tls, "")
	switch res.code {
	case 400, 401, 404, 405, 429, 501:
	case 200:
		if finish {
			viol = append(viol, "F6 200 on a refused webauthn finish (no credential is registered)")
		}
	default:
		viol = append(viol, fmt.Sprintf("F6 webauthn status %d", res.code))
	}
	if minted > 0 || res.session() != nil {
		viol = append(viol, "F1 webauthn finish minted a session with no registered credential")
	}
	reach, tag := fedModelReach([]byte(body), finish)
	if path == "/auth/webauthn/passwordless/begin" {
		reach, tag = true, "" // reads no body (webauthn.go BeginWebAuthnPasswordlessLogin)
	}
	if method == http.MethodPost && reserved > 0 && !reach {
		pre := "F7"
		if tag != "" {
			pre = "F7k-" + tag
		}
		viol = append(viol, fmt.Sprintf("%s malformed request reached the core: %d login-budget slot(s) reserved for a body the model refuses (len=%d)", pre, reserved, len(body)))
	}
	if method == http.MethodPost && reserved == 0 && reach && res.code != 429 {
		viol = append(viol, fmt.Sprintf("F7 anti-vacuity: well-formed request (code %d) did not reach the core", res.code))
	}
	return viol
}

// ---- tests ------------------------------------------------------------------

// fedKnown lists triaged, still-open findings. Entry "webauthn-login-trailing-data":
// the webauthn login handlers read the body with decodeJSON (webauthn.go), which
// takes the first JSON value and ignores what follows; the MFA handlers use
// decodeStrictJSONBody (strict_body.go). Entry "webauthn-login-oversize-tail": the same
// decodeJSON wraps the body in io.LimitReader(64 KiB) and stops after the first value,
// so a body larger than the cap whose first value fits is processed, not refused.
// Class: HARDENING (both). Reproducer:
// TestFederatedLoginKnownFindingsReproduce (goes red when fixed).
var fedKnown = []struct{ id, prefix string }{
	{"webauthn-login-trailing-data", "F7k-trailing-data"},
	{"webauthn-login-oversize-tail", "F7k-oversize-tail"},
}

func fedSplitKnown(vs []string) (unknown []string) {
	for _, v := range vs {
		known := false
		for _, k := range fedKnown {
			if strings.HasPrefix(v, k.prefix) {
				known = true
				fmt.Printf("FED-KNOWN[%s] %s\n", k.id, v)
			}
		}
		if !known {
			unknown = append(unknown, v)
		}
	}
	return
}

func FuzzFederatedLoginHandlers(f *testing.F) {
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), "/dash", "", "", []byte(nil))
	f.Add(uint8(1), uint8(0), uint8(0), uint8(0), "/dash", "", "", []byte(nil))
	f.Add(uint8(2), uint8(1), uint8(0), uint8(0), "/x", "s", "t", []byte(nil))
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), "//evil.example", "", "", []byte(nil))
	f.Add(uint8(1), uint8(0), uint8(0), uint8(0), "/\\evil.example", "", "", []byte(nil))
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), "/%2f%2fevil.example", "", "", []byte(nil))
	f.Add(uint8(1), uint8(5), uint8(0), uint8(0), "/dash", "", "", []byte(nil))    // callback without code
	f.Add(uint8(1), uint8(40), uint8(0), uint8(0), "/dash", "", "", []byte(nil))   // IdP error param
	f.Add(uint8(1), uint8(3), uint8(0), uint8(0), "/dash", "", "", []byte(nil))    // state mismatch
	f.Add(uint8(0), uint8(3), uint8(0), uint8(0), "/dash", "", "", []byte(nil))    // RelayState mismatch
	f.Add(uint8(0), uint8(100), uint8(0), uint8(0), "/dash", "", "", []byte(nil))  // unknown provider
	f.Add(uint8(0), uint8(0), uint8(2), uint8(0), "/dash", "", "", []byte(nil))    // JSON body to ACS
	f.Add(uint8(0), uint8(2), uint8(0), uint8(0x80), "/dash", "", "", []byte(nil)) // TLS handler, wrong response
	f.Add(uint8(2), uint8(1+24), uint8(0), uint8(0), "x", "a", "b", []byte(nil))
	env := newFedEnv(f)
	f.Fuzz(func(t *testing.T, scen, shape, ctype, flags uint8, p1, p2, p3 string, raw []byte) {
		fl := fedFlow{scen, shape, ctype, flags, p1, p2, p3, raw}
		if v := fedSplitKnown(env.runFlow(t, fl, fedMutation{})); len(v) > 0 {
			t.Fatalf("federated login handler violation(s):\n  %s", strings.Join(v, "\n  "))
		}
	})
}

// TestFederatedLoginKnownFindingsReproduce runs each Known entry's reproducer
// WITHOUT the suppression and requires its violation, so the entry goes red
// (and must be deleted) the day the defect is fixed.
func TestFederatedLoginKnownFindingsReproduce(t *testing.T) {
	e := newFedEnv(t)
	// trailing data after the object (shape 1+24: finish, valid credential);
	// whitespace tail past the cap (shape 0+48: login/begin, object then 70000 spaces)
	for i, fl := range []fedFlow{
		{scen: 2, shape: 1 + 24, p1: "x", p2: "s", p3: "t"},
		{scen: 2, shape: 0 + 48, p1: "x", p2: "s", p3: "t"},
	} {
		vs := e.runFlow(t, fl, fedMutation{})
		found := false
		for _, v := range vs {
			if strings.HasPrefix(v, fedKnown[i].prefix) {
				found = true
			}
		}
		if !found {
			t.Errorf("known finding %q no longer reproduces (fixed?): violations=%v -- delete the fedKnown entry", fedKnown[i].id, vs)
		}
	}
}

// TestFederatedLoginControl: the pristine program of each scenario is judged
// clean AND produced the success it models, so a green fuzz run is not a
// deny-everything fixture.
func TestFederatedLoginControl(t *testing.T) {
	e := newFedEnv(t)
	for name, fl := range map[string]fedFlow{
		"saml":         {scen: 0, p1: "/dash"},
		"saml-tls":     {scen: 0, flags: 0x80, p1: "/dash"},
		"oidc":         {scen: 1, p1: "/dash"},
		"oidc-tls":     {scen: 1, flags: 0x80, p1: "/dash"},
		"wa-finish":    {scen: 2, shape: 1},
		"wa-pwdless":   {scen: 2, shape: 3},
		"wa-begin":     {scen: 2, shape: 0},
		"saml-badrt":   {scen: 0, p1: "//evil.example"},
		"oidc-badrt":   {scen: 1, p1: "/\\evil.example"},
		"saml-nostate": {scen: 0, shape: 4},
	} {
		if v := e.runFlow(t, fl, fedMutation{}); len(v) > 0 {
			t.Errorf("%s: %v", name, v)
		}
	}
	// the pristine login really mints (anti-vacuity of F1/F8): drive it by hand
	ip := e.ip()
	br, _ := e.begin(e.router, "/auth/saml/corp/login", fedFlow{p1: "/dash"}, ip)
	if br.code != http.StatusFound {
		t.Fatalf("control begin: %d", br.code)
	}
	e.saml.mu.Lock()
	st := e.saml.relay
	e.saml.mu.Unlock()
	r := httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", strings.NewReader(url.Values{"RelayState": {st}, "SAMLResponse": {"valid"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = ip
	res := e.do(e.router, r)
	if e.minted(0, res) != 1 || res.session() == nil || !strings.Contains(res.loc, "return_to=%2Fdash") {
		t.Fatalf("control: pristine SAML login did not mint a session / carry return_to: code=%d loc=%q", res.code, res.loc)
	}
}

// TestFederatedLoginOraclesRedGreen: each oracle fires on a deliberate defect
// injected into the harness's view of the handler output (fedMutation) and is
// silent on the same flow without it.
func TestFederatedLoginOraclesRedGreen(t *testing.T) {
	e := newFedEnv(t)
	cases := []struct {
		name   string
		fl     fedFlow
		m      fedMutation
		prefix string
	}{
		{"F1-cookie-on-error", fedFlow{scen: 0, p1: "/dash", p2: "x", shape: 3}, fedMutation{cookieOnError: true}, "F1"},
		{"F5-canary-echo", fedFlow{scen: 0, p1: "/dash"}, fedMutation{leakCanary: true}, "F5"},
		{"F3-open-redirect", fedFlow{scen: 1, p1: "/dash"}, fedMutation{openRedirect: true}, "F3"},
		{"F2-httponly-dropped", fedFlow{scen: 0, p1: "/dash"}, fedMutation{dropHTTPOnly: true}, "F2"},
		{"F6-status-500", fedFlow{scen: 0, p1: "/dash", shape: 100}, fedMutation{status500: true}, "F6"},
	}
	for _, c := range cases {
		if v := e.runFlow(t, c.fl, fedMutation{}); len(v) != 0 {
			t.Errorf("%s: unmutated flow not clean: %v", c.name, v)
		}
		v := e.runFlow(t, c.fl, c.m)
		hit := false
		for _, s := range v {
			hit = hit || strings.HasPrefix(s, c.prefix)
		}
		if !hit {
			t.Errorf("%s: oracle %s did not fire on the injected defect: %v", c.name, c.prefix, v)
		}
	}
}

// TestFedSafeReturnToBoundaries pins the oracle itself: a control byte in the
// fragment is same-origin, anywhere before it (or a host form) is not.
func TestFedSafeReturnToBoundaries(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"/#\x01", true},
		{"/dash#frag\x7f", true},
		{"/dash", true},
		{"", true},
		{"/\x01#", false},
		{"/\x01", false},
		{"//evil.example", false},
		{"/\\evil.example", false},
		{"https://evil.example/", false},
	} {
		if got := fedSafeReturnTo(c.in); got != c.want {
			t.Errorf("fedSafeReturnTo(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
