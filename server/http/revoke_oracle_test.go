package http

import (
	"context"
	"fmt"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded PCG for reproducible test sequences, not a secret
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/reachcheck"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// Revocation-completeness oracle (ORACLE-REVOKE-1, docs/fuzzing/revoke-oracle.md).
//
// A sequence of up to rvMaxSteps operations (mint a session, PAT or
// impersonation session; suspend, force a password reset, revoke sessions,
// change a password, remove the admin role) runs against a real router, core
// and SQLite store inside a testing/synctest bubble, so the auth cache's TTLs,
// the impersonation ceiling cache and session lifetimes run on virtual time at
// their production values. After every operation and after every virtual-time
// advance, every credential ever minted is probed on every access path and
// the answer is compared with rvModel: a credential derived from a revoked or
// restricted principal must be refused, at every later virtual time, except
// inside the documented grace windows the model names.

const (
	rvOpLogin = iota
	rvOpPAT
	rvOpImpersonate
	rvOpSuspend
	rvOpRestrict
	rvOpRevokeSessions
	rvOpChangePassword
	rvOpDemote
	rvOpCount
)

var rvOpNames = [rvOpCount]string{"login", "pat", "impersonate", "suspend", "restrict", "revoke-sessions", "change-password", "demote"}

const rvMaxSteps = 8

// rvAdvances are the virtual-time steps: inside the auth-cache tombstone
// (invalidTokenTTL 10 s), just after it, past the positive cache
// (validTokenTTL 30 s), past the impersonation ceiling cache (60 s) and the
// model's ceiling grace, past the impersonation session TTL (1 h) and past an
// ordinary session's lifetime.
var rvAdvances = []time.Duration{0, 5 * time.Second, 11 * time.Second, 31 * time.Second,
	61 * time.Second, 91 * time.Second, time.Hour + time.Second, 25 * time.Hour}

type rvWorld struct {
	t      *testing.T
	ctx    context.Context
	c      *core.KeyorixCore
	router http.Handler
	rootID uint
	ids    [rvPrincipals]uint
	names  [rvPrincipals]string
	pw     [rvPrincipals]string
	pwSeq  int
	m      rvModel
	trace  []string
	probes int

	// Reach tracking for the non-vacuity declarations.
	refused  [rvOpCount]bool
	revoked  bool
	advanced bool
}

func newRVWorld(t *testing.T) *rvWorld {
	t.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	// The probes present revoked credentials from httptest's one address; a
	// budget spent by an earlier input would turn a live probe into a 429.
	resetTokenAuthFailureBudgets()
	cfg := &config.Config{Server: config.ServerConfig{HTTP: config.ServerInstanceConfig{Enabled: true, Port: "8080"}}}
	c := newTestCore(t)
	// Wired as server startup wires them (server/bootstrap_token.go); NewRouter does not.
	c.SetTokenCacheInvalidator(customMiddleware.InvalidateTokenCacheByHash)
	c.SetTokenCacheClearer(customMiddleware.ClearTokenCacheIfCached)
	_ = createTestToken(t, c) // bootstraps testadmin, the actor of every admin operation
	ctx := context.Background()
	root, err := c.Storage().GetUserByUsername(ctx, "testadmin")
	if err != nil {
		t.Fatalf("root lookup: %v", err)
	}
	w := &rvWorld{t: t, ctx: ctx, c: c, rootID: root.ID, names: [rvPrincipals]string{"rvadmin", "rvtarget", "rvuser"}}
	for p := range rvPrincipals {
		w.pw[p] = "CorrectHorseBattery9!"
		u, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: w.names[p], Email: w.names[p] + "@example.com", Password: w.pw[p]})
		if err != nil {
			t.Fatalf("create %s: %v", w.names[p], err)
		}
		w.ids[p] = u.ID
	}
	if err := c.AssignRoleToUser(ctx, "rvadmin@example.com", "admin"); err != nil {
		t.Fatalf("assign admin role: %v", err)
	}
	if w.router, err = NewRouter(cfg, c); err != nil {
		t.Fatalf("router: %v", err)
	}
	return w
}

func (w *rvWorld) mint(kind rvCredKind, p, actor rvPrincipal, token string, dbID uint, exp *time.Time) {
	var ttl time.Duration
	if exp != nil {
		ttl = time.Until(*exp)
	}
	cr := w.m.mint(kind, p, actor, ttl)
	cr.token, cr.dbID = token, dbID
}

// step runs one operation; an operation the server refuses changes nothing in
// the model (a refusal never grants access).
func (w *rvWorld) step(op int, p rvPrincipal) {
	ctx, c := w.ctx, w.c
	var err error
	switch op {
	case rvOpLogin:
		s := &core.LoginRequest{Username: w.names[p], Password: w.pw[p], IPAddress: "192.0.2.1"}
		sess, _, lerr := c.Login(ctx, s)
		if lerr == nil {
			if !w.m.mayStart(rvSession, p) {
				w.fail("login of %s succeeded while suspended", p)
			}
			w.mint(rvSession, p, p, sess.SessionToken, sess.ID, sess.ExpiresAt)
		}
		err = lerr
	case rvOpPAT:
		if !w.m.mayStart(rvPAT, p) {
			err = fmt.Errorf("not reachable: %s may not create a token", p)
			break
		}
		res, perr := c.CreateOwnPAT(ctx, w.ids[p], fmt.Sprintf("rv-%d", len(w.m.creds)), nil, nil, 0, 0, nil)
		if perr == nil {
			w.mint(rvPAT, p, p, res.PlainToken, res.Token.ID, res.Token.ExpiresAt)
		}
		err = perr
	case rvOpImpersonate:
		if !w.m.mayStart(rvImpersonation, rvTarget) {
			err = fmt.Errorf("not reachable: impersonation gates refuse")
			break
		}
		sess, _, ierr := c.StartImpersonation(ctx, w.ids[rvAdmin], w.ids[rvTarget], "192.0.2.1")
		if ierr == nil {
			w.mint(rvImpersonation, rvTarget, rvAdmin, sess.SessionToken, sess.ID, sess.ExpiresAt)
		}
		err = ierr
	case rvOpSuspend:
		if err = c.SuspendUser(ctx, w.rootID, w.ids[p]); err == nil {
			w.m.suspend(p)
		}
	case rvOpRestrict:
		if w.m.suspended[p] {
			// The model has no combined suspended+restricted state; this
			// ordering is not driven (docs/fuzzing/revoke-oracle.md).
			err = fmt.Errorf("not driven: restrict after suspend")
			break
		}
		if err = c.RequirePasswordReset(ctx, w.rootID, w.ids[p]); err == nil {
			w.m.restrict(p)
		}
	case rvOpRevokeSessions:
		if _, err = c.RevokeUserSessions(ctx, w.rootID, w.ids[p]); err == nil {
			w.m.revokeSessions(p)
		}
	case rvOpChangePassword:
		w.pwSeq++
		next := fmt.Sprintf("Revoke-Oracle-%d-Battery9!", w.pwSeq)
		if err = c.ChangePassword(ctx, w.ids[p], w.pw[p], next, ""); err == nil {
			w.pw[p] = next
			w.m.changePassword(p)
		}
	case rvOpDemote:
		if err = c.RemoveRoleFromUser(ctx, "rvadmin@example.com", "admin"); err == nil {
			w.m.demote()
		}
	}
	line := fmt.Sprintf("t=%v %s(%s)", w.m.now, rvOpNames[op], p)
	if err != nil {
		line += " refused: " + firstLine(err.Error())
		w.refused[op] = true
	} else {
		if w.refused[op] {
			reachcheck.Reached("revoke.operation-refused-then-retried")
		}
		if op == rvOpRevokeSessions {
			w.revoked = true
		}
	}
	w.trace = append(w.trace, line)
}

func (w *rvWorld) advance(d time.Duration) {
	if d == 0 {
		return
	}
	time.Sleep(d) // virtual: the bubble's clock jumps
	w.m.advance(d)
	w.advanced = true
	w.trace = append(w.trace, fmt.Sprintf("advance %v", d))
}

// probeAll asks every access path of every credential and checks the model.
func (w *rvWorld) probeAll() {
	for _, cr := range w.m.creds {
		for path := range rvPaths {
			want := w.m.expect(cr, path)
			if want == rvAny {
				continue
			}
			w.probes++
			if w.revoked {
				reachcheck.Reached("revoke.sessions-revoked-before-probe")
			}
			if w.advanced {
				reachcheck.Reached("revoke.clock-advanced-then-probed")
			}
			if cr.kind == rvImpersonation {
				reachcheck.Reached("revoke.impersonation-active-during-probe")
			}
			if want == rvMustDeny {
				reachcheck.Reached("revoke.refusal-required-and-probed")
			}
			got, detail := w.probe(cr, path)
			if want == rvMustDeny && got {
				w.fail("%s accepted on %s path, want refusal (%s): %s", cr, path, cr.why, detail)
			}
			if want == rvMustAllow && !got {
				w.fail("%s refused on %s path, want acceptance (model non-vacuity): %s", cr, path, detail)
			}
		}
	}
}

func (w *rvWorld) probe(cr *rvCred, path rvPath) (allowed bool, detail string) {
	switch path {
	case rvPathHTTP, rvPathHTTPAdmin:
		target := "/api/v1/auth/tokens"
		if path == rvPathHTTPAdmin {
			target = "/api/v1/users"
		}
		// Every probe comes from httptest's one address, and each dead credential
		// spends the per-address failed-token budget (burst 10, refill 1/s on a
		// clock that stands still inside a probe round). A fresh budget per request
		// keeps a 429 from standing in for the 401 or 2xx under test; resetting
		// once per world (newRVWorld) does not cover a round with many dead ones.
		resetTokenAuthFailureBudgets()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+cr.token)
		rec := httptest.NewRecorder()
		w.router.ServeHTTP(rec, req)
		return rec.Code/100 == 2, "GET " + target + " -> " + strconv.Itoa(rec.Code)
	case rvPathCore:
		var err error
		if cr.kind == rvPAT {
			_, _, _, _, err = w.c.ValidatePATToken(w.ctx, cr.token)
		} else {
			_, _, err = w.c.ValidateSessionToken(w.ctx, cr.token)
		}
		return err == nil, fmt.Sprintf("validate -> %v", err)
	case rvPathReauth:
		err := w.c.ReauthorizeImpersonation(w.ctx, w.ids[rvAdmin], w.ids[rvTarget])
		return err == nil, fmt.Sprintf("re-check -> %v", err)
	}
	return false, "unknown path"
}

func (w *rvWorld) fail(format string, args ...any) {
	w.t.Helper()
	w.t.Fatalf("revocation oracle: "+format+"\nsequence:\n  %s", append(args, strings.Join(w.trace, "\n  "))...)
}

// runRVSequence runs one decoded sequence in a fresh world and returns the
// number of probes asked.
func runRVSequence(t *testing.T, steps []synctestfuzz.Step) (probes int) {
	rvWarmUp.Do(func() { rvRunWarmUp(t) })
	reachcheck.Declare("revoke-oracle",
		"revoke.sessions-revoked-before-probe",
		"revoke.impersonation-active-during-probe",
		"revoke.refusal-required-and-probed",
		"revoke.clock-advanced-then-probed",
		"revoke.operation-refused-then-retried")
	synctestfuzz.Run(t, func(t *testing.T) {
		w := newRVWorld(t)
		// Runs first among the cleanups, also after a failed probe: background
		// workers (the audit flusher idles out after 200 ms) must end before
		// the bubble does, or synctest reports a deadlock over the failure.
		t.Cleanup(func() { time.Sleep(time.Second) })
		for _, s := range steps {
			w.step(int(s.Op), rvPrincipal(int(s.Arg)%int(rvPrincipals)))
			w.probeAll()
			if s.Advance > 0 {
				w.advance(s.Advance)
				w.probeAll()
			}
		}
		probes = w.probes
	})
	return probes
}

var rvWarmUp sync.Once

// rvRunWarmUp runs every operation and probe once OUTSIDE a bubble. Process-wide
// caches (GORM schema caches in the store, among others) hold a channel made by
// whichever goroutine filled them first; filled inside one bubble, they are
// fatal to read from the next. Filling them here keeps every bubble clean.
func rvRunWarmUp(t *testing.T) {
	w := newRVWorld(t)
	for op := range rvOpCount {
		w.step(op, rvAdmin)
		w.step(op, rvUser)
	}
	for _, cr := range w.m.creds {
		for path := range rvPaths {
			w.probe(cr, path)
		}
	}
}

func rvDecode(data []byte) []synctestfuzz.Step {
	return synctestfuzz.Decode(data, rvOpCount, rvMaxSteps, rvAdvances)
}

// rvAdv is the index of d in rvAdvances, for readable seeds.
func rvAdv(d time.Duration) byte {
	for i, a := range rvAdvances {
		if a == d {
			return byte(i)
		}
	}
	panic(fmt.Sprintf("advance %v is not in rvAdvances", d))
}

// rvNamedSequences are fixed sequences for the paths the oracle was built to
// watch. Each triple is (operation, principal, advance index).
var rvNamedSequences = map[string][][3]byte{
	// An impersonation session whose admin is moved into a restricted state is
	// refused right away, after the cache tombstone lapses, and later.
	"impersonator-restricted": {
		{rvOpImpersonate, byte(rvAdmin), rvAdv(0)},
		{rvOpRestrict, byte(rvAdmin), rvAdv(11 * time.Second)},
		{rvOpLogin, byte(rvUser), rvAdv(31 * time.Second)},
	},
	// Revoking the admin's sessions also ends, at once, an impersonation
	// session it started that the auth cache already holds.
	"impersonator-sessions-revoked": {
		{rvOpImpersonate, byte(rvAdmin), rvAdv(0)},
		{rvOpRevokeSessions, byte(rvAdmin), rvAdv(11 * time.Second)},
	},
	"impersonator-suspended": {
		{rvOpLogin, byte(rvAdmin), rvAdv(0)},
		{rvOpImpersonate, byte(rvAdmin), rvAdv(5 * time.Second)},
		{rvOpSuspend, byte(rvAdmin), rvAdv(11 * time.Second)},
		{rvOpLogin, byte(rvAdmin), rvAdv(31 * time.Second)},
	},
	"impersonator-demoted": {
		{rvOpLogin, byte(rvAdmin), rvAdv(0)},
		{rvOpPAT, byte(rvAdmin), rvAdv(0)},
		{rvOpImpersonate, byte(rvAdmin), rvAdv(0)},
		{rvOpDemote, byte(rvAdmin), rvAdv(61 * time.Second)},
		{rvOpLogin, byte(rvUser), rvAdv(91 * time.Second)},
	},
	"password-change-ends-tokens": {
		{rvOpLogin, byte(rvUser), rvAdv(0)},
		{rvOpPAT, byte(rvUser), rvAdv(5 * time.Second)},
		{rvOpRestrict, byte(rvUser), rvAdv(11 * time.Second)},
		{rvOpLogin, byte(rvUser), rvAdv(0)},
		{rvOpChangePassword, byte(rvUser), rvAdv(31 * time.Second)},
		{rvOpLogin, byte(rvUser), rvAdv(25 * time.Hour)},
	},
	// A restricted principal may not create a token; once it has changed its
	// password the same operation succeeds, and the token minted before the
	// restriction stays dead. Drives revoke.operation-refused-then-retried in
	// every run of the named sequences and the fuzz seed corpus, which CI may
	// put in a different shard from TestRevokeOracle_RandomSequences.
	"restricted-pat-retried-after-password-change": {
		{rvOpPAT, byte(rvUser), rvAdv(0)},
		{rvOpRestrict, byte(rvUser), rvAdv(11 * time.Second)},
		{rvOpPAT, byte(rvUser), rvAdv(0)},
		{rvOpChangePassword, byte(rvUser), rvAdv(5 * time.Second)},
		{rvOpPAT, byte(rvUser), rvAdv(31 * time.Second)},
	},
	// Four impersonation sessions of the target die together when the admin is
	// restricted, so one probe round asks more dead credentials over HTTP than
	// the per-address failed-token budget allows. The live session probed after
	// them must still be accepted: a 429 from that budget is not a revocation
	// verdict (probe resets the budget before each request).
	"many-dead-credentials-in-one-round": {
		{rvOpImpersonate, byte(rvAdmin), rvAdv(5 * time.Second)},
		{rvOpImpersonate, byte(rvTarget), rvAdv(11 * time.Second)},
		{rvOpImpersonate, byte(rvTarget), rvAdv(11 * time.Second)},
		{rvOpImpersonate, byte(rvTarget), rvAdv(61 * time.Second)},
		{rvOpRestrict, byte(rvAdmin), rvAdv(61 * time.Second)},
		{rvOpRestrict, byte(rvAdmin), rvAdv(0)},
		{rvOpRestrict, byte(rvAdmin), rvAdv(0)},
		{rvOpLogin, byte(rvTarget), rvAdv(0)},
	},
	"target-restricted-then-suspended": {
		{rvOpImpersonate, byte(rvAdmin), rvAdv(0)},
		{rvOpRestrict, byte(rvTarget), rvAdv(11 * time.Second)},
		{rvOpSuspend, byte(rvTarget), rvAdv(time.Hour + time.Second)},
	},
}

func TestRevokeOracle_NamedSequences(t *testing.T) {
	for name, seq := range rvNamedSequences {
		t.Run(name, func(t *testing.T) {
			t.Logf("probes=%d", runRVSequence(t, rvDecode(synctestfuzz.Seed(seq...))))
		})
	}
}

// TestRevokeOracle_RandomSequences explores pseudo-random sequences of length
// 1..rvMaxSteps from a fixed seed (REVOKE_ORACLE_SEQUENCES raises the count
// for a survey run; REVOKE_ORACLE_SEED changes the stream).
func TestRevokeOracle_RandomSequences(t *testing.T) {
	n, seed := 48, uint64(1)
	if v, err := strconv.Atoi(os.Getenv("REVOKE_ORACLE_SEQUENCES")); err == nil && v > 0 {
		n = v
	}
	if v, err := strconv.ParseUint(os.Getenv("REVOKE_ORACLE_SEED"), 10, 64); err == nil {
		seed = v
	}
	rng := rand.New(rand.NewPCG(seed, 0x5245564f4b45))
	total := 0
	for i := range n {
		data := make([]byte, 3*(1+rng.IntN(rvMaxSteps)))
		for j := range data {
			data[j] = byte(rng.UintN(256))
		}
		t.Run(fmt.Sprintf("seq%03d", i), func(t *testing.T) {
			total += runRVSequence(t, rvDecode(data))
		})
	}
	t.Logf("sequences=%d probes=%d", n, total)
}

func FuzzRevokeOracleSequence(f *testing.F) {
	for _, seq := range rvNamedSequences {
		f.Add(synctestfuzz.Seed(seq...))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		runRVSequence(t, rvDecode(data))
	})
}
