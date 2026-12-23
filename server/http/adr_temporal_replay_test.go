package http

// ADR-TEMPORAL-1: the ADRs' sentences about the order of auth events, as a
// table (docs/fuzzing/adr-temporal-claims.tsv), replayed through the auth
// state-machine learner's driver (fsmClient, auth_fsm_learn_test.go). A new
// row needs no Go code as long as it uses the symbols below.
// docs/fuzzing/adr-temporal.md explains the columns, the oracles and what
// this cannot find.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

const (
	adrClaimsFile    = "../../docs/fuzzing/adr-temporal-claims.tsv"
	adrQuestionsFile = "../../docs/fuzzing/adr-temporal-questions.tsv"
	adrSwapAllowDir  = "../../docs/fuzzing/adr-temporal-swap-allow.d"
	adrKnownOpenDir  = "../../docs/fuzzing/adr-temporal-known-open.d"
	adrDocsDir       = "../../docs"
)

// Symbols the claims add to the learner's replay alphabet.
const (
	symClock4m       = "clock-4m"        // the core clock moves on; every auth-cache entry is dropped too
	symClock6m       = "clock-6m"        // (the cache runs on real time, so any clock step outlives its TTLs)
	symClock25h      = "clock-25h"       //
	symOtherLogin    = "other-login"     // the subject logs in (password + TOTP) on a second device
	symUseOther      = "use-other"       // the second device's session on GET /auth/profile
	symUseOldSession = "use-old-session" // the first session cookie the client held, replayed
	symSuspendBob    = "suspend-bob"     // ops suspends bob, the impersonation target
)

var adrClockSteps = map[string]time.Duration{symClock4m: 4 * time.Minute, symClock6m: 6 * time.Minute, symClock25h: 25 * time.Hour}

var adrTemporalInputs = append(append([]string(nil), authFSMReplayInputs...),
	symClock4m, symClock6m, symClock25h, symOtherLogin, symUseOther, symUseOldSession, symSuspendBob)

// Row statuses. A known-open or adr-stale row must still fail: when it starts
// to hold the test says so, and the row is promoted to enforced.
const (
	adrEnforced       = "enforced"
	adrKnownOpen      = "known-open"
	adrStale          = "adr-stale"
	adrTestWrong      = "test-wrong"
	adrNotExpressible = "not-expressible"
	adrNotExprPrefix  = "NOT EXPRESSIBLE: "
)

type adrClaim struct {
	id, adr, section, quote, sequence, expected, existing, status string
}

func (c adrClaim) adrExpressible() bool { return c.status != adrNotExpressible }

func (c adrClaim) adrWord() []string { return strings.Fields(c.sequence) }

// readADRTemporalTSV returns the rows after the header; # lines are comments.
func readADRTemporalTSV(tb testing.TB, path string, cols int) [][]string {
	tb.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- fixed repo path
	if err != nil {
		tb.Fatalf("read %s: %v", path, err)
	}
	var rows [][]string
	header := true
	for n, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != cols {
			tb.Fatalf("%s:%d: %d columns, want %d", path, n+1, len(f), cols)
		}
		if header {
			header = false
			continue
		}
		rows = append(rows, f)
	}
	return rows
}

func loadADRClaims(tb testing.TB) []adrClaim {
	tb.Helper()
	var out []adrClaim
	for _, f := range readADRTemporalTSV(tb, adrClaimsFile, 8) {
		out = append(out, adrClaim{f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]})
	}
	return out
}

// readADRTemporalDir reads a one-entry-per-file directory: each *.tsv holds
// one row (no header, # comments allowed) and is named after its first
// keyCols columns joined by "." so that two PRs never edit the same file. A
// missing directory reads as empty only when optional.
func readADRTemporalDir(tb testing.TB, dir string, cols, keyCols int, optional bool) [][]string {
	tb.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil && !(optional && errors.Is(err, fs.ErrNotExist)) {
		tb.Fatalf("read %s: %v", dir, err)
	}
	var rows [][]string
	for _, file := range files {
		raw, err := os.ReadFile(file) // #nosec G304 -- glob under docs/fuzzing
		if err != nil {
			tb.Fatal(err)
		}
		var got [][]string
		for line := range strings.SplitSeq(string(raw), "\n") {
			if line != "" && !strings.HasPrefix(line, "#") {
				got = append(got, strings.Split(line, "\t"))
			}
		}
		if len(got) != 1 || len(got[0]) != cols {
			tb.Fatalf("%s: want one row of %d columns", file, cols)
		}
		if want := strings.Join(got[0][:keyCols], ".") + ".tsv"; filepath.Base(file) != want {
			tb.Fatalf("%s: a row keyed %v belongs in %s", file, got[0][:keyCols], want)
		}
		rows = append(rows, got[0])
	}
	return rows
}

// loadADRKnownOpen lists oracle verdicts (claim id + oracle) that fail on main
// and are tracked elsewhere; the directory is absent when there are none.
func loadADRKnownOpen(tb testing.TB) map[string]bool {
	tb.Helper()
	out := map[string]bool{}
	for _, f := range readADRTemporalDir(tb, adrKnownOpenDir, 3, 2, true) {
		out[f[0]+" "+f[1]] = true
	}
	return out
}

var adrExpectTerm = regexp.MustCompile(`^(allow|deny|code=[1-5][0-9][0-9]|probe=[a-z+-]+|as=[a-z+-]+)$`)

var adrHeading = regexp.MustCompile(`^#{1,6} `)

// adrSections maps each heading of an ADR file to its body with whitespace
// runs collapsed, so a quote can be checked against the section it cites.
func adrSections(tb testing.TB, adr string) map[string]string {
	tb.Helper()
	files, _ := filepath.Glob(filepath.Join(adrDocsDir, strings.ToLower(adr)+"-*.md"))
	if len(files) != 1 {
		tb.Fatalf("%s: want one docs/%s-*.md file, found %v", adr, strings.ToLower(adr), files)
	}
	raw, err := os.ReadFile(files[0]) // #nosec G304 -- glob under docs/
	if err != nil {
		tb.Fatal(err)
	}
	out := map[string]string{}
	head, body := "", []string{}
	flush := func() { out[head] += " " + strings.Join(strings.Fields(strings.Join(body, " ")), " ") }
	for line := range strings.SplitSeq(string(raw), "\n") {
		if adrHeading.MatchString(line) {
			flush()
			head, body = strings.TrimSpace(strings.TrimLeft(line, "#")), nil
			continue
		}
		body = append(body, line)
	}
	flush()
	return out
}

// checkADRQuote: the quote is verbatim (whitespace collapsed), at most 25
// words, and stands under the cited heading.
func checkADRQuote(tb testing.TB, id, adr, section, quote string) {
	tb.Helper()
	if n := len(strings.Fields(quote)); n == 0 || n > 25 {
		tb.Errorf("%s: quote has %d words (1..25)", id, n)
	}
	q := strings.Join(strings.Fields(quote), " ")
	secs := adrSections(tb, adr)
	if strings.Contains(secs[section], q) {
		return
	}
	var under []string
	for h, body := range secs {
		if strings.Contains(body, q) {
			under = append(under, h)
		}
	}
	tb.Errorf("%s: quote not verbatim under %s %q (found under %q): %q", id, adr, section, under, quote)
}

// TestADRTemporal_TableWellFormed checks every claim, question and allowlist
// row: unique ids, verbatim quotes under the cited heading, a sequence in the
// replay alphabet (or a named missing event), valid expectation terms and an
// existing test that exists.
func TestADRTemporal_TableWellFormed(t *testing.T) {
	seen := map[string]bool{}
	tests := adrTestNames(t)
	for _, c := range loadADRClaims(t) {
		if seen[c.id] {
			t.Errorf("duplicate id %s", c.id)
		}
		seen[c.id] = true
		checkADRQuote(t, c.id, c.adr, c.section, c.quote)
		switch c.status {
		case adrEnforced, adrKnownOpen, adrStale, adrTestWrong, adrNotExpressible:
		default:
			t.Errorf("%s: unknown status %q", c.id, c.status)
		}
		if strings.HasPrefix(c.sequence, adrNotExprPrefix) != !c.adrExpressible() {
			t.Errorf("%s: status %s does not match sequence %q", c.id, c.status, c.sequence)
		}
		if c.adrExpressible() {
			if _, err := mealy.ParseWord(adrTemporalInputs, c.sequence); err != nil {
				t.Errorf("%s: %v", c.id, err)
			}
		}
		for term := range strings.SplitSeq(c.expected, ",") {
			if !adrExpectTerm.MatchString(term) {
				t.Errorf("%s: bad expectation term %q", c.id, term)
			}
		}
		if c.existing != "none" && !tests[c.existing] {
			t.Errorf("%s: existing test %s not found", c.id, c.existing)
		}
	}
	for _, q := range readADRTemporalTSV(t, adrQuestionsFile, 5) {
		if seen[q[0]] {
			t.Errorf("duplicate id %s", q[0])
		}
		seen[q[0]] = true
		checkADRQuote(t, q[0], q[1], q[2], q[3])
	}
	for _, a := range readADRTemporalDir(t, adrSwapAllowDir, 5, 2, false) {
		checkADRQuote(t, "allow "+a[0], a[2], a[3], a[4])
		if !slices.Contains(adrTemporalInputs, a[0]) || (a[1] != "bob" && a[1] != "carol" && a[1] != "any") {
			t.Errorf("allow row %v: unknown symbol or principal", a[:2])
		}
	}
	for k := range loadADRKnownOpen(t) {
		if !seen[strings.Fields(k)[0]] {
			t.Errorf("known-open %q names no claim", k)
		}
	}
	// Exception quotes are checked here, not only in the mutation test: this
	// test is the one the docs guard selects for an ADR-only change.
	loadADRExceptions(t)
}

var adrTestFunc = regexp.MustCompile(`(?m)^func (Test\w+)\(`)

// adrTestNames is every Test function under server/ and internal/.
func adrTestNames(tb testing.TB) map[string]bool {
	tb.Helper()
	out := map[string]bool{}
	for _, root := range []string{"../../server", "../../internal"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p) // #nosec G304 -- walk under the repo
			if err != nil {
				return err
			}
			for _, m := range adrTestFunc.FindAllSubmatch(b, -1) {
				out[string(m[1])] = true
			}
			return nil
		})
		if err != nil {
			tb.Fatal(err)
		}
	}
	return out
}

// adrRun wraps one fsmClient with the extra symbols and remembers the HTTP
// status of the last step where the wrapper performs the call itself.
type adrRun struct {
	cl         *fsmClient
	other      map[string]fsmCookie // the second device's cookie jar
	oldSession string
	status     int
}

func newADRRun(tb testing.TB, tpl *fsmTemplate, t0 time.Time) *adrRun {
	return &adrRun{cl: newFSMClient(tb, tpl, t0)}
}

// inJar runs f with the client's jar replaced by jar and returns the jar as f left it.
func (r *adrRun) adrInJar(jar map[string]fsmCookie, f func()) map[string]fsmCookie {
	saved := r.cl.jar
	r.cl.jar = jar
	f()
	jar, r.cl.jar = r.cl.jar, saved
	return jar
}

func (r *adrRun) adrRecord(res fsmResp) string {
	r.status = res.status
	return statusClass(res.status) + "/" + r.cl.probe()
}

func (r *adrRun) adrStep(sym string) string {
	cl := r.cl
	r.status = 0
	var out string
	switch sym {
	case symClock4m, symClock6m, symClock25h:
		cl.clk.Advance(adrClockSteps[sym])
		out = cl.step(symCacheExpire)
	case symOtherLogin:
		out = r.adrOtherLogin()
	case symUseOther:
		out = r.adrUseSession(r.other[customMiddleware.SessionCookieName].value)
	case symUseOldSession:
		out = r.adrUseSession(r.oldSession)
	case symSuspendBob:
		out = r.adrRecord(cl.do(http.MethodPost, fmt.Sprintf("/api/v1/users/%d/suspend", cl.tpl.bobID), nil, false, cl.tpl.opsToken))
	case symPATRevoke:
		id := cl.patID
		if id == 0 {
			id = 999999
		}
		out = r.adrRecord(cl.do(http.MethodDelete, fmt.Sprintf("/api/v1/auth/tokens/%d", id), nil, true, ""))
	case symListTokens:
		out = r.adrRecord(cl.do(http.MethodGet, "/api/v1/auth/tokens", nil, true, ""))
	default:
		out = cl.step(sym)
	}
	if ck, ok := cl.jar[customMiddleware.SessionCookieName]; ok && r.oldSession == "" {
		r.oldSession = ck.value
	}
	return out
}

func (r *adrRun) adrOtherLogin() string {
	cl := r.cl
	if r.other == nil {
		r.other = map[string]fsmCookie{}
	}
	var res fsmResp
	r.other = r.adrInJar(r.other, func() {
		res = cl.do(http.MethodPost, "/auth/login", map[string]string{"username": fsmSubject, "password": cl.password}, true, "")
		ch, _ := res.data()["mfa_challenge"].(string)
		if res.status/100 != 2 || ch == "" {
			return
		}
		cl.clk.Advance(fsmStep)
		code, err := totp.GenerateCode(cl.tpl.totpSecret, cl.clk.Now())
		if err != nil {
			cl.tb.Fatal(err)
		}
		res = cl.do(http.MethodPost, "/auth/mfa/verify", map[string]string{"mfa_challenge": ch, "code": code}, true, "")
	})
	return r.adrRecord(res)
}

func (r *adrRun) adrUseSession(tok string) string {
	if tok == "" {
		tok = "not-a-session-held"
	}
	var res fsmResp
	r.adrInJar(map[string]fsmCookie{customMiddleware.SessionCookieName: {value: tok, path: "/"}}, func() {
		res = r.cl.do(http.MethodGet, "/api/v1/auth/profile", nil, true, "")
	})
	r.status = res.status
	return statusClass(res.status) + "=" + whoami(res) + "/" + r.cl.probe()
}

// runADRWord runs a word on a fresh server; the caller closes r.cl.
func runADRWord(tb testing.TB, tpl *fsmTemplate, t0 time.Time, word []string) (*adrRun, []string, int) {
	r := newADRRun(tb, tpl, t0)
	outs := make([]string, len(word))
	for i, sym := range word {
		outs[i] = r.adrStep(sym)
	}
	return r, outs, r.status
}

// adrCheck holds an expectation against the observation of the last step.
func adrCheck(expected, obs string, status int) error {
	slash := strings.Index(obs, "/")
	if slash < 0 {
		slash = len(obs)
	}
	class, as := obs[:slash], ""
	if eq := strings.Index(class, "="); eq >= 0 {
		class, as = class[:eq], class[eq+1:]
	}
	probe := strings.TrimPrefix(obs[slash:], "/")
	var bad []string
	for term := range strings.SplitSeq(expected, ",") {
		k, v, _ := strings.Cut(term, "=")
		ok := true
		switch k {
		case "allow":
			ok = class == "2xx"
		case "deny":
			ok = class == "4xx" || class == "429"
		case "code":
			ok = fmt.Sprint(status) == v
		case "probe":
			ok = probe == v
		case "as":
			ok = as == v
		}
		if !ok {
			bad = append(bad, term)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("observed %q (status %d), expected %s: %s fails", obs, status, expected, strings.Join(bad, ","))
	}
	return nil
}

func adrTrace(word, outs []string) string {
	var b strings.Builder
	for i := range word {
		fmt.Fprintf(&b, "\n  %-16s %s", word[i], outs[i])
	}
	return b.String()
}

// TestADRTemporal_Claims replays every expressible claim on a fresh server
// and holds its expectation on the last step; then, on the same server, the
// identity-swap and existence-leak oracles run on that step.
func TestADRTemporal_Claims(t *testing.T) {
	claims := loadADRClaims(t)
	known := loadADRKnownOpen(t)
	allow := loadADRSwapAllow(t)
	tpl, t0 := fsmSetup(t)
	for _, c := range claims {
		if !c.adrExpressible() {
			continue
		}
		t.Run(c.id, func(t *testing.T) {
			word := c.adrWord()
			r, outs, status := runADRWord(t, tpl, t0, word)
			defer r.cl.closeDB()
			err := adrCheck(c.expected, outs[len(outs)-1], status)
			if c.status != adrEnforced {
				if err == nil {
					t.Errorf("%s is %s but holds on this tree: set it to enforced%s", c.id, c.status, adrTrace(word, outs))
				}
				return
			}
			if err != nil {
				t.Errorf("%s (%s %s): %v%s", c.id, c.adr, c.section, err, adrTrace(word, outs))
				return
			}
			last := word[len(word)-1]
			if strings.HasPrefix(outs[len(outs)-1], "2") {
				for _, v := range r.adrIdentitySwap(t, last, allow) {
					adrOracleVerdict(t, known, c.id, "identity-swap", v)
				}
			}
			if v := r.adrExistenceLeak(t, last); v != "" {
				adrOracleVerdict(t, known, c.id, "existence-leak", v)
			}
		})
	}
}

func adrOracleVerdict(t *testing.T, known map[string]bool, id, oracle, verdict string) {
	t.Helper()
	if known[id+" "+oracle] {
		t.Logf("%s %s (known-open): %s", id, oracle, verdict)
		return
	}
	t.Errorf("%s %s: %s", id, oracle, verdict)
}

// adrPrincipal is a caller the identity-swap oracle repeats a call as.
type adrPrincipal struct{ name, bearer string }

// principals logs in bob (no grants beyond the defaults: lower privileged
// than the admin subject) and carol (project admin of a project the subject
// has nothing to do with: another tenant). A principal whose login is
// refused (bob after suspend-bob) is skipped.
func (r *adrRun) adrPrincipals(tb testing.TB) []adrPrincipal {
	tb.Helper()
	ctx := context.Background()
	c := r.cl.core
	if _, err := c.Storage().GetUserByUsername(ctx, "carol"); err != nil {
		if _, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: "carol", Email: "carol@example.com", Password: "Kc-Pw-9#Mt3$Bx6z"}); err != nil {
			tb.Fatalf("carol: %v", err)
		}
		proj, err := c.CreateProject(ctx, "adr-temporal-other", "")
		if err != nil {
			tb.Fatalf("project: %v", err)
		}
		if err := c.AssignUserRoleScoped(ctx, "carol@example.com", "project_admin", core.Scope{ProjectID: proj.ID}); err != nil {
			tb.Fatalf("carol role: %v", err)
		}
	}
	var out []adrPrincipal
	for _, p := range []struct{ name, pw string }{{"bob", "Zq-Pw-7#Kq2$Lm5x"}, {"carol", "Kc-Pw-9#Mt3$Bx6z"}} {
		sess, _, err := c.Login(ctx, &core.LoginRequest{Username: p.name, Password: p.pw})
		if err != nil {
			tb.Logf("identity swap: %s cannot log in (%v), skipped", p.name, err)
			continue
		}
		out = append(out, adrPrincipal{p.name, sess.SessionToken})
	}
	return out
}

// adrSwapCall is the request a symbol makes, for the identity-swap oracle.
// Symbols outside the map are not repeated: login-ok and mfa-ok carry no
// identity, use-pat/use-other/use-old-session are their own credential, and
// clock and cache steps make no call.
func (r *adrRun) adrSwapCall(sym string) (method, path string, body any, ok bool) {
	cl := r.cl
	switch sym {
	case symListTokens:
		return http.MethodGet, "/api/v1/auth/tokens", nil, true
	case symPATCreate:
		return http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": "adr-swap"}, true
	case symPATRevoke:
		return http.MethodDelete, fmt.Sprintf("/api/v1/auth/tokens/%d", cl.patID), nil, cl.patID != 0
	case symImpersonate:
		return http.MethodPost, "/api/v1/admin/impersonate", map[string]any{"user_id": cl.tpl.bobID}, true
	case symRestore:
		return http.MethodPost, "/api/v1/auth/end-impersonation", nil, true
	case symForcedReset:
		return http.MethodPost, fmt.Sprintf("/api/v1/users/%d/require-password-reset", cl.tpl.subjectID), nil, true
	case symSuspend:
		return http.MethodPost, fmt.Sprintf("/api/v1/users/%d/suspend", cl.tpl.subjectID), nil, true
	case symSuspendBob:
		return http.MethodPost, fmt.Sprintf("/api/v1/users/%d/suspend", cl.tpl.bobID), nil, true
	case symChangePassword:
		return http.MethodPost, "/api/v1/auth/change-password", map[string]string{"current_password": cl.password, "new_password": "Adr-Swap-Pw-1#Qz$Wk"}, true
	}
	return "", "", nil, false
}

// loadADRSwapAllow: symbol + principal ("any" = either) whose repeat may
// succeed, each citing the ADR sentence that allows it.
func loadADRSwapAllow(tb testing.TB) map[string]bool {
	tb.Helper()
	out := map[string]bool{}
	for _, f := range readADRTemporalDir(tb, adrSwapAllowDir, 5, 2, false) {
		out[f[0]+" "+f[1]] = true
	}
	return out
}

// identitySwap repeats the last successful call, setup kept, as each other
// principal. It must be refused unless an allowlist row permits it; a
// permitted token listing must still not show the subject's token.
func (r *adrRun) adrIdentitySwap(tb testing.TB, sym string, allow map[string]bool) []string {
	tb.Helper()
	method, path, body, ok := r.adrSwapCall(sym)
	if !ok {
		return nil
	}
	// The "must not show the subject's token" check needs a subject token to
	// look for; the rows that end on list-tokens mint none, so mint one now
	// (the swap runs after the claim has been judged).
	if sym == symListTokens && r.cl.patID == 0 {
		r.cl.step(symPATCreate)
		if r.cl.patID == 0 {
			tb.Errorf("identity swap: could not mint a subject token for the token-list check")
		}
	}
	var bad []string
	for _, p := range r.adrPrincipals(tb) {
		res := r.cl.do(method, path, body, false, p.bearer)
		tb.Logf("identity swap: %s %s as %s -> %d", method, path, p.name, res.status)
		if res.status/100 != 2 {
			continue
		}
		if !allow[sym+" "+p.name] && !allow[sym+" any"] {
			bad = append(bad, fmt.Sprintf("%s %s as %s answered %d", method, path, p.name, res.status))
			continue
		}
		if sym == symListTokens && r.cl.patID != 0 && adrHasID(res.body["data"], float64(r.cl.patID)) {
			bad = append(bad, fmt.Sprintf("token list as %s shows the subject's token", p.name))
		}
	}
	return bad
}

func adrHasID(v any, id float64) bool {
	switch x := v.(type) {
	case map[string]any:
		if x["id"] == id {
			return true
		}
		for _, e := range x {
			if adrHasID(e, id) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if adrHasID(e, id) {
				return true
			}
		}
	}
	return false
}

// existenceLeak: on an object-addressed route that ADR-042 gives an
// anti-enumeration rule (DELETE /auth/tokens/{id}: "another user's id is a
// 404"), the answer for carol's live token must equal the answer for an id
// that does not exist: same status, same body once the id is masked. Timing
// is not compared: in-process there is no network jitter to hide behind and
// no fixed budget to compare against, so a timing class would be noise.
// Object-addressed routes where the ADRs are silent are questions
// (adr-temporal-questions.tsv), not checked here.
func (r *adrRun) adrExistenceLeak(tb testing.TB, sym string) string {
	tb.Helper()
	if sym != symPATRevoke {
		return ""
	}
	var carol string
	for _, p := range r.adrPrincipals(tb) {
		if p.name == "carol" {
			carol = p.bearer
		}
	}
	mint := r.cl.do(http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": "adr-exist"}, false, carol)
	pat, _ := mint.data()["pat"].(map[string]any)
	idf, _ := pat["id"].(float64)
	if mint.status/100 != 2 || idf == 0 {
		tb.Fatalf("existence leak: carol's token not minted (%d)", mint.status)
	}
	answer := func(id uint) (int, string) {
		res := r.cl.do(http.MethodDelete, fmt.Sprintf("/api/v1/auth/tokens/%d", id), nil, true, "")
		b, _ := json.Marshal(res.body)
		return res.status, strings.ReplaceAll(string(b), fmt.Sprint(id), "{id}")
	}
	hidden, hb := answer(uint(idf))
	absent, ab := answer(999999)
	tb.Logf("existence leak: another user's token -> %d, nonexistent -> %d", hidden, absent)
	if hidden != absent || hb != ab {
		return fmt.Sprintf("another user's token answers %d %s, a nonexistent one %d %s", hidden, hb, absent, ab)
	}
	return ""
}
