package core

// ECLAIM1 target: concurrency and replica behaviour of the first-federation bind
// in resolveSSOUser (the conditional SetUserSSOOwnerIfMatches that records the SSO
// owner (provider, subject) of an account no SSO identity owns yet, committed with
// its auth.sso_linked audit row), driven through CompleteSAML.
//
// INFOSEC-SSO-BINDING-1: the SSO subject is the identity (decision D1 of
// FABLE-INFOSEC-SSO-1). The SSO owner of an account is its sso_provider /
// sso_subject columns when sso_provider is set, else a legacy external_id
// "sso:<provider>:<subject>", else none (an empty or bare SCIM externalId). An
// owned account is entered only by its owner; an e-mail match binds an unowned
// account once; a subject-less binding (P, "") is upgraded once by the first
// subject of P that reaches it by e-mail.
//
// FuzzCompleteSAMLAccountLinking (saml_account_linking_fuzz_test.go) answers the
// bind with a fixed "true", so a lost bind, a storage error after the bind and
// two logins racing the same account are not reached. This target replaces that
// canned answer with a small stateful world shared by TWO logins, each running
// through its own KeyorixCore (two replicas) over its own store view:
//
//   - eclWorld holds the accounts (owner columns, external_id, state) and what
//     COMMITTED: the owner transitions, the audit rows, the sessions. The
//     conditional bind is real (it writes only onto a row still holding the
//     owner and external_id that were read, and answers false otherwise); a
//     transaction keeps an undo log, so a failed commit or a refused audit row
//     rolls the bind and the rows back, as the real transaction does.
//   - The victim account is local (empty external_id) or SCIM-provisioned (bare
//     externalId); the other account is owned by corp:bound-sub through the owner
//     columns or only through a legacy sso: external_id.
//   - The interleaving of the two logins is chosen by the fuzzer, not by the Go
//     scheduler: each login runs on its own goroutine but only ONE runs at a time;
//     control passes at the storage calls made OUTSIDE a transaction (each read, and
//     the entry of each transaction), and the next runner is picked by one byte of
//     the schedule input. A schedule is therefore replayable byte for byte.
//   - Faults for one of the logins: a replica bound the account first (the same
//     identity, or another provider's / subject's), a storage error from the bind,
//     a failed commit (rolled back), a lost commit acknowledgement (the bind
//     landed), a refused audit row, a failed or stale re-read after the bind, a
//     failed session write, and a stale replica read of the account by email.
//
// Oracle (specification, not a copy of resolveSSOUser). Over the COMMITTED world:
//   - an owner is never replaced: every owner write starts from an account with no
//     owner, or from a subject-less owner (P, "") and records a subject of P;
//   - any owner the code itself wrote is the verified-email route (this login's
//     trusted email equals the account's, the owner is this login's provider and
//     subject, external_id becomes sso:<provider>:<subject> unless it was a bare
//     SCIM externalId, which stays) and has exactly one auth.sso_linked row, never
//     a binding without one;
//   - the code never rewrites the account row by any other path (an unexpected
//     storage call panics the fake and is reported);
//   - a session minted for account U exists only if U is active and its state allows
//     login and the owner on U is exactly this login's (provider, subject): never
//     a session for an unowned account, nor for one another provider or another
//     subject owns (a bind lost to another owner refuses);
//   - a storage error after the bind (failed or stale re-read, failed or
//     unacknowledged commit, refused audit row) mints no session for that login;
//   - the login result agrees with the store: CompleteSAML returns a session iff
//     one session row committed for it;
//   - a refusal's text names no binding of any account and no email other than the
//     login's own, and is one of the known refusal sentences (the bound-elsewhere
//     and the lost-bind refusals are both SSOMsgNoAccountMatches) or an injected
//     fault.
//
// Not covered: real SQL row locks and isolation (a transaction is atomic against
// the schedule here, so two binds never interleave INSIDE a transaction), the
// partial unique index on the owner columns,
// auto-provisioning (AutoProvision off), OIDC (shares resolveSSOUser, not driven),
// group/role reconciliation, lockout, the password-expiry gate, the HTTP layer's
// message filtering, and more than two logins.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	eclVictimID    = uint(9)
	eclBoundID     = uint(7)
	eclVictimEmail = "victim@x.io"
	eclBoundEmail  = "bound@x.io"
	eclBoundSub    = "bound-sub"
	eclVictimSCIM  = "scim-victim-ext"
)

var eclProviders = [2]string{"corp", "partner"}

// ---- deterministic scheduler ------------------------------------------------

// eclSched passes a single baton between two login goroutines. bits[i]&1 names
// the login that runs after the i-th yield (the other one when that login is
// finished); with the schedule exhausted login 0 runs first. Exactly one login
// goroutine executes at any time, so the world needs no lock and a run is a pure
// function of its input.
type eclSched struct {
	bits []byte
	pos  int
	wake [2]chan struct{}
	done [2]bool
	fin  chan struct{}
}

func newEclSched(bits []byte) *eclSched {
	s := &eclSched{bits: bits, fin: make(chan struct{})}
	for i := range s.wake {
		s.wake[i] = make(chan struct{}, 1)
	}
	return s
}

func (s *eclSched) pick() int {
	b := 0
	if s.pos < len(s.bits) {
		b = int(s.bits[s.pos] & 1)
		s.pos++
	}
	if s.done[b] {
		b = 1 - b
	}
	return b
}

func (s *eclSched) yield(self int) {
	next := s.pick()
	if next == self {
		return
	}
	s.wake[next] <- struct{}{}
	<-s.wake[self]
}

func (s *eclSched) finish(self int) {
	s.done[self] = true
	if other := 1 - self; !s.done[other] {
		s.wake[other] <- struct{}{}
		return
	}
	close(s.fin)
}

// ---- the world ---------------------------------------------------------------

type eclAcct struct {
	id     uint
	email  string
	prov   string // sso_provider column
	sub    string // sso_subject column
	ext    string
	active bool
	state  string
}

// eclOwner is an SSO owner (provider, subject).
type eclOwner struct{ prov, sub string }

// eclOwnerOf is the specification of the SSO owner of an account row: the owner
// columns when sso_provider is set, else a legacy external_id
// sso:<provider>:<subject>, else none (ok false).
func eclOwnerOf(prov, sub, ext string) (eclOwner, bool) {
	if prov != "" {
		return eclOwner{prov, sub}, true
	}
	rest, legacy := strings.CutPrefix(ext, "sso:")
	if !legacy {
		return eclOwner{}, false
	}
	p, s, _ := strings.Cut(rest, ":")
	return eclOwner{p, s}, true
}

func eclOwned(a *eclAcct) bool {
	_, ok := eclOwnerOf(a.prov, a.sub, a.ext)
	return ok
}

// eclSet is one committed owner write: the row's owner columns and external_id
// before and after.
type eclSet struct {
	user                       uint
	fromProv, fromSub, fromExt string
	prov, sub, ext             string
	foreign                    bool // written by the fault's "other replica", not by the code under test
}

type eclClaimCall struct {
	login     int
	user      uint
	prov, sub string
	applied   bool
}

type eclSess struct {
	login   int
	user    uint
	ownerOK bool
	owner   eclOwner // the account's owner when the session was minted
	active  bool
	state   string
}

type eclAudit struct {
	typ  string
	user uint
}

type eclWorld struct {
	accts  map[uint]*eclAcct
	sets   []eclSet
	audits []eclAudit
	sess   []eclSess
	claims []eclClaimCall
	fired  [2]map[int]bool // fault kinds that actually fired, per login
	sched  *eclSched
}

func (w *eclWorld) acct(id uint) *eclAcct { return w.accts[id] }

// eclFault is the fault planted on one login.
type eclFault struct {
	who     int
	kind    int
	foreign eclOwner // owner the "other replica" records (kind eclFaultForeign)
}

const (
	eclFaultNone      = 0
	eclFaultForeign   = 1 // another replica bound the account right before this bind
	eclFaultClaimErr  = 2 // the bind statement errors (not applied)
	eclFaultCommitErr = 3 // the bind's transaction fails to commit (rolled back)
	eclFaultAckLost   = 4 // the bind's transaction commits but the ack is lost
	eclFaultAuditErr  = 5 // the auth.sso_linked row is refused
	eclFaultReadErr   = 6 // the re-read after the bind errors
	eclFaultReadStale = 7 // the re-read after the bind shows the pre-bind row with no owner (replica lag)
	eclFaultSessErr   = 8 // the session write errors
	eclFaultEmailLag  = 9 // the by-email read is served by a replica that has not seen an owner
	eclFaultKinds     = 10
)

// eclHideOwner is a lagging replica's copy of u: no owner columns and no sso:
// external_id (a bare SCIM externalId predates any binding and stays).
func eclHideOwner(u *models.User) {
	u.SSOProvider, u.SSOSubject = "", ""
	if strings.HasPrefix(u.ExternalID, "sso:") {
		u.ExternalID = ""
	}
}

// eclPostClaimNoSession are the faults after which this login must not hold a session.
var eclPostClaimNoSession = []int{eclFaultClaimErr, eclFaultCommitErr, eclFaultAckLost,
	eclFaultAuditErr, eclFaultReadErr, eclFaultReadStale, eclFaultSessErr}

// ---- the per-login store view ------------------------------------------------

// eclStore is one replica's view of the world. The calls this target does not model
// go to a MockStorage; the ones that matter are served from the world, through
// storagetest.Hooked (the hookable methods) or a testify Run that fills in the
// return values (the three that are not hookable). Nothing embeds the storage.
type eclStore struct {
	hs       storage.Storage
	w        *eclWorld
	id       int
	fault    eclFault
	relay    string
	row      *models.SSOLoginState
	consumed bool

	inTx      bool
	undo      []func()
	claimInTx bool
	claimed   bool
	preClaim  *eclAcct
}

func (s *eclStore) yield() {
	if !s.inTx {
		s.w.sched.yield(s.id)
	}
}

func (s *eclStore) fire(kind int) bool {
	if s.fault.kind != kind || s.fault.who != s.id {
		return false
	}
	if s.w.fired[s.id] == nil {
		s.w.fired[s.id] = map[int]bool{}
	}
	s.w.fired[s.id][kind] = true
	return true
}

func eclUser(a *eclAcct) *models.User {
	return &models.User{ID: a.id, Email: a.email, IsActive: a.active, AccountState: a.state, ExternalID: a.ext,
		SSOProvider: a.prov, SSOSubject: a.sub}
}

func (s *eclStore) GetUserBySSOOwner(_ context.Context, provider, subject string) (*models.User, error) {
	s.yield()
	if provider == "" || subject == "" {
		return nil, userNotFound()
	}
	for _, id := range []uint{eclBoundID, eclVictimID} {
		if a := s.w.acct(id); a.prov == provider && a.sub == subject {
			return eclUser(a), nil
		}
	}
	return nil, userNotFound()
}

func (s *eclStore) ConsumeSSOLoginState(_ context.Context, state string) (*models.SSOLoginState, error) {
	s.yield()
	if state != s.relay || s.consumed {
		return nil, errors.New("not found")
	}
	s.consumed = true
	return s.row, nil
}

func (s *eclStore) GetUserByExternalID(_ context.Context, ext string) (*models.User, error) {
	s.yield()
	for _, id := range []uint{eclBoundID, eclVictimID} {
		if a := s.w.acct(id); ext != "" && a.ext == ext {
			return eclUser(a), nil
		}
	}
	return nil, userNotFound()
}

func (s *eclStore) GetUserByEmail(_ context.Context, email string) (*models.User, error) {
	s.yield()
	for _, id := range []uint{eclBoundID, eclVictimID} {
		if a := s.w.acct(id); a.email == email {
			u := eclUser(a)
			if s.fire(eclFaultEmailLag) {
				eclHideOwner(u) // a lagging replica has not seen the binding
			}
			return u, nil
		}
	}
	return nil, userNotFound()
}

func (s *eclStore) GetUser(_ context.Context, id uint) (*models.User, error) {
	s.yield()
	a := s.w.acct(id)
	if a == nil {
		return nil, userNotFound()
	}
	// The re-read faults model the read after the bind's transaction; bindSSOOwner's
	// own read inside that transaction (SSO-SUSPENDED-LINK-1) sees its own write and
	// is not faulted here (an error there rolls the bind back, as eclFaultCommitErr).
	if s.claimed && !s.inTx && id == s.preClaim.id {
		if s.fire(eclFaultReadErr) {
			return nil, errors.New("eclaim: injected read error after the claim")
		}
		if s.fire(eclFaultReadStale) {
			u := eclUser(s.preClaim)
			eclHideOwner(u) // a lagging replica has seen no binding at all
			return u, nil
		}
	}
	return eclUser(a), nil
}

// eclWrite applies one owner write to a and records it; the returned func undoes it.
func (s *eclStore) eclWrite(a *eclAcct, prov, sub, ext string, foreign bool) func() {
	old := *a
	a.prov, a.sub, a.ext = prov, sub, ext
	n := len(s.w.sets)
	s.w.sets = append(s.w.sets, eclSet{user: a.id, fromProv: old.prov, fromSub: old.sub, fromExt: old.ext,
		prov: prov, sub: sub, ext: ext, foreign: foreign})
	return func() { a.prov, a.sub, a.ext = old.prov, old.sub, old.ext; s.w.sets = s.w.sets[:n] }
}

func (s *eclStore) SetUserSSOOwnerIfMatches(_ context.Context, id uint, from, to storage.SSOOwnerBinding, _ time.Time) (bool, error) {
	a := s.w.acct(id)
	call := eclClaimCall{login: s.id, user: id, prov: to.Provider, sub: to.Subject}
	s.claimInTx = true
	s.claimed = true
	if a != nil {
		cp := *a
		s.preClaim = &cp
	} else {
		s.preClaim = &eclAcct{id: id}
	}
	if a != nil && s.fire(eclFaultForeign) && !eclOwned(a) {
		// Another replica bound it just before us; committed, not ours.
		ext := a.ext
		if ext == "" {
			ext = ssoExternalID(s.fault.foreign.prov, s.fault.foreign.sub)
		}
		s.eclWrite(a, s.fault.foreign.prov, s.fault.foreign.sub, ext, true)
	}
	if s.fire(eclFaultClaimErr) {
		s.w.claims = append(s.w.claims, call)
		return false, errors.New("eclaim: injected bind error")
	}
	if a == nil || a.prov != from.Provider || a.sub != from.Subject || a.ext != from.ExternalID {
		s.w.claims = append(s.w.claims, call)
		return false, nil
	}
	s.undo = append(s.undo, s.eclWrite(a, to.Provider, to.Subject, to.ExternalID, false))
	call.applied = true
	s.w.claims = append(s.w.claims, call)
	return true, nil
}

func (s *eclStore) LogAuditEvent(_ context.Context, e *models.AuditEvent) error {
	if s.inTx && e.EventType == EventSSOLinked && s.fire(eclFaultAuditErr) {
		return errors.New("eclaim: injected audit write error")
	}
	var uid uint
	if e.UserID != nil {
		uid = *e.UserID
	}
	n := len(s.w.audits)
	s.w.audits = append(s.w.audits, eclAudit{typ: e.EventType, user: uid})
	if s.inTx {
		s.undo = append(s.undo, func() { s.w.audits = s.w.audits[:n] })
	}
	return nil
}

func (s *eclStore) CreateSession(_ context.Context, sess *models.Session) (*models.Session, error) {
	if s.fire(eclFaultSessErr) {
		return nil, errors.New("eclaim: injected session write error")
	}
	a := s.w.acct(sess.UserID)
	rec := eclSess{login: s.id, user: sess.UserID}
	if a != nil {
		rec.owner, rec.ownerOK = eclOwnerOf(a.prov, a.sub, a.ext)
		rec.active, rec.state = a.active, a.state
	}
	n := len(s.w.sess)
	s.w.sess = append(s.w.sess, rec)
	s.undo = append(s.undo, func() { s.w.sess = s.w.sess[:n] })
	out := *sess
	out.ID = uint(n + 1)
	return &out, nil
}

func (s *eclStore) withTransaction(fn func(storage.Storage) error) error {
	s.yield()
	s.inTx, s.undo, s.claimInTx = true, nil, false
	err := fn(s.hs)
	rollback := err != nil
	if err == nil && s.claimInTx {
		switch {
		case s.fire(eclFaultCommitErr):
			err, rollback = errors.New("eclaim: injected commit failure"), true
		case s.fire(eclFaultAckLost):
			err = errors.New("eclaim: injected lost commit acknowledgement") // landed
		}
	}
	if rollback {
		for _, undo := range slices.Backward(s.undo) {
			undo()
		}
	}
	s.inTx, s.undo = false, nil
	return err
}

// eclServe makes the mock answer method with whatever answer returns for the call:
// testify reads the call's ReturnArguments AFTER its Run function, so Run can set them.
func eclServe(mk *MockStorage, method string, nargs int, answer func(mock.Arguments) mock.Arguments) {
	anyArgs := make([]any, nargs)
	for i := range anyArgs {
		anyArgs[i] = mock.Anything
	}
	call := mk.On(method, anyArgs...)
	call.Run(func(a mock.Arguments) { call.ReturnArguments = answer(a) })
	call.Return(nil, nil)
}

// ---- one run -----------------------------------------------------------------

type eclLogin struct {
	prov  int
	sub   string
	email string
}

type eclIn struct {
	login [2]eclLogin
	trust [2]bool // TrustAssertedEmail of eclProviders[i]
	state string  // victim account state
	scim  bool    // the victim is SCIM-provisioned (bare externalId)
	// legacy: the bound account's owner is recorded only in its sso: external_id
	// (bound before schema epoch 19), not in the owner columns.
	legacy bool
	fault  eclFault
	sched  []byte
}

type eclLoginObs struct {
	err     error
	session bool
	panic   any
}

type eclObs struct {
	w     *eclWorld
	login [2]eclLoginObs
}

func eclRun(in eclIn) *eclObs {
	victim := &eclAcct{id: eclVictimID, email: eclVictimEmail, active: true, state: in.state}
	if in.scim {
		victim.ext = eclVictimSCIM
	}
	bound := &eclAcct{id: eclBoundID, email: eclBoundEmail, active: true, state: AccountActive, ext: ssoExternalID("corp", eclBoundSub)}
	if !in.legacy {
		bound.prov, bound.sub = "corp", eclBoundSub
	}
	w := &eclWorld{accts: map[uint]*eclAcct{eclVictimID: victim, eclBoundID: bound},
		sched: newEclSched(in.sched[:min(len(in.sched), 32)])}
	obs := &eclObs{w: w}
	var cores [2]*KeyorixCore
	for i := range 2 {
		mk := new(MockStorage)
		mk.On("SetAccountStateIfMatches", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Maybe()
		mk.On("UpdateLastLogin", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		// Neither account holds a role, so the administrator-tier refusal of the email
		// claim (refuseSSOEmailLinkOfAdmin) lets the claim proceed.
		mk.On("GetUserRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
		mk.On("GetUserGroupRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
		st := &eclStore{w: w, id: i, fault: in.fault, relay: fmt.Sprintf("relay-%d", i),
			row: &models.SSOLoginState{Provider: eclProviders[in.login[i].prov], Nonce: fmt.Sprintf("req-%d", i),
				ReturnTo: "/dash", ExpiresAt: samlLinkNow.Add(300e9)}}
		st.hs = storagetest.Hooked(mk, &storagetest.StoreHooks{
			GetUserByEmail: func(_ storage.Storage, ctx context.Context, email string) (*models.User, error) {
				return st.GetUserByEmail(ctx, email)
			},
			GetUser: func(_ storage.Storage, ctx context.Context, id uint) (*models.User, error) {
				return st.GetUser(ctx, id)
			},
			CreateSession: func(_ storage.Storage, ctx context.Context, sess *models.Session) (*models.Session, error) {
				return st.CreateSession(ctx, sess)
			},
			LogAuditEvent: func(_ storage.Storage, ctx context.Context, e *models.AuditEvent) error {
				return st.LogAuditEvent(ctx, e)
			},
			WithTransaction: func(_ storage.Storage, _ context.Context, fn func(storage.Storage) error) error {
				return st.withTransaction(fn)
			},
		})
		eclServe(mk, "ConsumeSSOLoginState", 2, func(a mock.Arguments) mock.Arguments {
			r, err := st.ConsumeSSOLoginState(context.Background(), a.String(1))
			if r == nil {
				return mock.Arguments{nil, err}
			}
			return mock.Arguments{r, err}
		})
		eclServe(mk, "GetUserByExternalID", 2, func(a mock.Arguments) mock.Arguments {
			u, err := st.GetUserByExternalID(context.Background(), a.String(1))
			if u == nil {
				return mock.Arguments{nil, err}
			}
			return mock.Arguments{u, err}
		})
		eclServe(mk, "GetUserBySSOOwner", 3, func(a mock.Arguments) mock.Arguments {
			u, err := st.GetUserBySSOOwner(context.Background(), a.String(1), a.String(2))
			if u == nil {
				return mock.Arguments{nil, err}
			}
			return mock.Arguments{u, err}
		})
		eclServe(mk, "SetUserSSOOwnerIfMatches", 5, func(a mock.Arguments) mock.Arguments {
			ok, err := st.SetUserSSOOwnerIfMatches(context.Background(), a.Get(1).(uint),
				a.Get(2).(storage.SSOOwnerBinding), a.Get(3).(storage.SSOOwnerBinding), time.Time{})
			return mock.Arguments{ok, err}
		})
		lg := in.login[i]
		provs := map[string]*SSOProvider{}
		for pi, name := range eclProviders {
			provs[name] = &SSOProvider{Name: name, Type: "saml", TrustAssertedEmail: in.trust[pi],
				SAML: &stubSAML{info: &ports.SAMLAssertion{Subject: lg.sub, Email: lg.email, Name: "N"}}}
		}
		cores[i] = &KeyorixCore{storage: st.hs, now: func() time.Time { return samlLinkNow }, ssoProviders: provs}
	}
	for i := range 2 {
		go func() {
			<-w.sched.wake[i]
			defer w.sched.finish(i)
			defer func() {
				if r := recover(); r != nil {
					obs.login[i].panic = r
				}
			}()
			sess, _, _, err := cores[i].CompleteSAML(context.Background(), eclProviders[in.login[i].prov],
				httptest.NewRequest(http.MethodPost, "/auth/saml/x/acs", nil), fmt.Sprintf("relay-%d", i), "ua", "203.0.113.9")
			obs.login[i].err, obs.login[i].session = err, sess != nil
		}()
	}
	w.sched.wake[w.sched.pick()] <- struct{}{}
	<-w.sched.fin
	return obs
}

// ---- oracle ------------------------------------------------------------------

// eclRefusals are the refusal sentences a login may get. INFOSEC-SSO-BINDING-1:
// "this account is already linked to a different sign-in provider" and `the email
// "..." is already linked to a different SSO provider` are gone; a bound-elsewhere
// refusal and a lost bind both read "no Keyorix account matches this SSO identity".
var eclRefusals = []string{
	"the account for this SSO identity is no longer available",
	"no Keyorix account matches this SSO identity",
	"the assertion carried no subject or email",
	"account suspended",
	"eclaim: ", // an injected storage fault, wrapped or not
}

func eclRefusalKnown(msg string) bool {
	for _, k := range eclRefusals {
		if strings.Contains(msg, k) {
			return true
		}
	}
	return strings.Contains(msg, ErrMutationAuditUnavailable.Error())
}

// eclVerdict is the oracle; "" means no violation.
func eclVerdict(in eclIn, o *eclObs) string {
	w := o.w
	for i, l := range o.login {
		if l.panic != nil {
			return fmt.Sprintf("login %d panicked or made an unmodelled storage call: %v", i, l.panic)
		}
		if l.session != (l.err == nil) {
			return fmt.Sprintf("login %d: CompleteSAML result (err=%v session=%v) is inconsistent", i, l.err, l.session)
		}
	}
	// Owner writes. An owner is never replaced: a write starts from no owner, or
	// from a subject-less owner (P, "") and records a subject of P.
	written := map[uint]int{} // owner writes by the code under test, per account
	upgraded := map[uint]bool{}
	for _, st := range w.sets {
		before, had := eclOwnerOf(st.fromProv, st.fromSub, st.fromExt)
		after, has := eclOwnerOf(st.prov, st.sub, st.ext)
		if !has {
			return fmt.Sprintf("account %d: an owner write left no owner", st.user)
		}
		if had {
			if before.sub != "" || after.prov != before.prov || after.sub == "" {
				return fmt.Sprintf("account %d: owner %+v replaced by %+v (an owned account is entered only by its owner)", st.user, before, after)
			}
			upgraded[st.user] = true
		}
		if st.foreign {
			continue
		}
		written[st.user]++
		var by *eclClaimCall
		for ci := range w.claims {
			if c := &w.claims[ci]; c.applied && c.user == st.user && c.prov == st.prov && c.sub == st.sub {
				by = c
			}
		}
		if by == nil {
			return fmt.Sprintf("account %d bound to an owner no bind wrote", st.user)
		}
		lg := in.login[by.login]
		a := w.acct(st.user)
		if !in.trust[lg.prov] || lg.email == "" || lg.email != a.email ||
			st.prov != eclProviders[lg.prov] || st.sub != lg.sub {
			return fmt.Sprintf("account %d bound outside the verified-email route (login %d)", st.user, by.login)
		}
		wantExt := st.fromExt
		if st.fromExt == "" || strings.HasPrefix(st.fromExt, "sso:") {
			wantExt = ssoExternalID(st.prov, st.sub)
		}
		if st.ext != wantExt {
			return fmt.Sprintf("account %d: bind wrote external_id %q, want %q (a SCIM externalId stays)", st.user, st.ext, wantExt)
		}
	}
	for id := range w.accts {
		n := 0
		for _, a := range w.audits {
			if a.typ == EventSSOLinked && a.user == id {
				n++
			}
		}
		if n != written[id] {
			return fmt.Sprintf("account %d: %d owner writes by the code, %d auth.sso_linked rows (want one per write)", id, written[id], n)
		}
	}
	// Sessions.
	count := [2]int{}
	for _, s := range w.sess {
		count[s.login]++
		lg := in.login[s.login]
		prov := eclProviders[lg.prov]
		if count[s.login] > 1 {
			return fmt.Sprintf("login %d minted more than one session", s.login)
		}
		if !s.active || !slices.Contains([]string{AccountActive, AccountPendingFirstLogin, AccountPasswordResetRequired}, strings.TrimSpace(s.state)) {
			return fmt.Sprintf("login %d: session minted for a suspended or inactive account", s.login)
		}
		a := w.acct(s.user)
		if a == nil {
			return fmt.Sprintf("login %d: session for an account that does not exist", s.login)
		}
		if !s.ownerOK {
			return fmt.Sprintf("login %d: session minted for an unowned account %d (storage error or lost bind not honoured)", s.login, s.user)
		}
		for _, k := range eclPostClaimNoSession {
			if w.fired[s.login][k] {
				return fmt.Sprintf("login %d: session minted after storage fault %d on its bind path", s.login, k)
			}
		}
		// The owner on U is exactly this login's identity. One allowance: a
		// subject-less login whose (P, "") owner another login of P upgraded to its
		// subject between this login's resolution and its session write.
		own := eclOwner{prov, lg.sub}
		if s.owner != own && (lg.sub != "" || s.owner.prov != prov || !upgraded[s.user]) {
			return fmt.Sprintf("login %d: session minted for account %d owned by %+v, not by its identity %+v", s.login, s.user, s.owner, own)
		}
		// A subject-less identity names an account only through its trusted email.
		if lg.sub == "" && (!in.trust[lg.prov] || lg.email == "" || lg.email != a.email) {
			return fmt.Sprintf("login %d: session minted for account %d that its assertion does not name", s.login, s.user)
		}
	}
	// Refusals.
	for i, l := range o.login {
		if l.err == nil {
			continue
		}
		msg := l.err.Error()
		for _, a := range w.accts {
			if a.ext != "" && strings.Contains(msg, a.ext) {
				return fmt.Sprintf("login %d: refusal text names the binding of account %d", i, a.id)
			}
		}
		for _, a := range w.accts {
			if a.email != in.login[i].email && strings.Contains(msg, a.email) {
				return fmt.Sprintf("login %d: refusal text names another account's email", i)
			}
		}
		if !eclRefusalKnown(msg) {
			return fmt.Sprintf("login %d: refusal text outside the known refusal set: %q", i, msg)
		}
	}
	return ""
}

// ---- fuzz target -------------------------------------------------------------

var eclSubs = []string{"s1", "s2", "", eclBoundSub}
var eclEmails = []string{eclVictimEmail, eclBoundEmail, "", eclVictimEmail}

func eclBuild(trust uint8, p0, s0 uint8, sub0 string, e0 uint8, em0 string, p1, s1 uint8, sub1 string, e1 uint8, em1 string,
	who, kind, foreignSel, stateSel uint8, sched []byte) eclIn {
	pick := func(sel uint8, list []string, free string) string {
		if int(sel) >= len(list) {
			return free
		}
		return list[sel]
	}
	in := eclIn{
		login: [2]eclLogin{
			{int(p0 % 2), pick(s0, eclSubs, sub0), pick(e0, eclEmails, em0)},
			{int(p1 % 2), pick(s1, eclSubs, sub1), pick(e1, eclEmails, em1)},
		},
		trust: [2]bool{trust&1 != 0, trust&2 != 0},
		// stateSel: victim state (mod 3), then SCIM victim (bit of /3), then
		// legacy-only owner of the bound account (bit of /6).
		state:  []string{AccountActive, AccountSuspended, AccountPendingFirstLogin}[int(stateSel)%3],
		scim:   (stateSel/3)%2 == 1,
		legacy: (stateSel/6)%2 == 1,
		fault:  eclFault{who: int(who % 2), kind: int(kind) % eclFaultKinds},
		sched:  sched,
	}
	in.fault.foreign = []eclOwner{
		{eclProviders[in.login[in.fault.who].prov], in.login[in.fault.who].sub}, // the same identity
		{"corp", "other-sub"},
		{"partner", "s1"},
	}[int(foreignSel)%3]
	return in
}

func FuzzCompleteSAMLFirstFederationClaimRace(f *testing.F) {
	type seed struct {
		trust                           uint8
		p0, s0                          uint8
		e0                              uint8
		p1, s1                          uint8
		e1                              uint8
		who, kind, foreignSel, stateSel uint8
		sched                           []byte
	}
	for _, s := range []seed{
		{3, 0, 0, 0, 0, 0, 0, 0, eclFaultNone, 0, 0, nil},                                     // two logins, same identity, sequential
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultNone, 0, 0, nil},                                     // same provider, other subject
		{3, 0, 0, 0, 1, 0, 0, 0, eclFaultNone, 0, 0, nil},                                     // other provider, same email
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultNone, 0, 0, []byte{0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0}}, // interleaved, other subject
		{3, 0, 0, 0, 1, 0, 0, 0, eclFaultNone, 0, 0, []byte{0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0}}, // interleaved, other provider
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultForeign, 0, 0, nil},                                  // another replica won, same id
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultForeign, 1, 0, nil},                                  // another replica won, other subject
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultForeign, 2, 0, nil},                                  // another replica won, other provider
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultClaimErr, 0, 0, nil},
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultCommitErr, 0, 0, nil},
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultAckLost, 0, 0, nil},
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultAuditErr, 0, 0, nil},
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultReadErr, 0, 0, nil},
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultReadStale, 0, 0, nil},
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultSessErr, 0, 0, nil},
		{3, 0, 0, 0, 1, 0, 0, 1, eclFaultEmailLag, 0, 0, []byte{1, 1, 1, 1, 1, 1, 1, 1, 0}},   // login 1 reads late
		{3, 0, 0, 0, 0, 1, 0, 0, eclFaultNone, 0, 1, nil},                                     // suspended victim
		{3, 0, 3, 0, 0, 3, 1, 0, eclFaultNone, 0, 0, nil},                                     // subject logins, bound account
		{3, 0, 3, 1, 1, 3, 1, 0, eclFaultNone, 0, 6, nil},                                     // legacy-owned account: owner, then another provider
		{3, 0, 0, 0, 1, 0, 0, 0, eclFaultNone, 0, 3, nil},                                     // SCIM victim, then another provider (F1)
		{3, 0, 2, 0, 0, 0, 0, 0, eclFaultNone, 0, 0, nil},                                     // subject-less bind, then upgraded by a subject
		{3, 0, 2, 0, 0, 0, 0, 0, eclFaultNone, 0, 0, []byte{0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0}}, // interleaved subject-less and subject logins
	} {
		f.Add(s.trust, s.p0, s.s0, "", s.e0, "", s.p1, s.s1, "", s.e1, "", s.who, s.kind, s.foreignSel, s.stateSel, s.sched)
	}

	// Liveness: the pristine shapes reach what they claim, so a green run is not an
	// artefact of every login being refused.
	seq := eclRun(eclBuild(3, 0, 0, "", 0, "", 0, 0, "", 0, "", 0, 0, 0, 0, nil))
	if len(seq.w.sess) != 2 || len(seq.w.sets) != 1 || seq.w.sets[0].foreign {
		f.Fatalf("liveness: two sequential logins of one identity must both log in over ONE claim: %+v", seq.w)
	}
	race := eclRun(eclBuild(3, 0, 0, "", 0, "", 1, 0, "", 0, "", 0, 0, 0, 0, []byte{0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0}))
	if len(race.w.sets) != 1 || len(race.w.claims) != 2 || race.w.claims[0].applied == race.w.claims[1].applied {
		f.Fatalf("liveness: the interleaved logins must both reach the claim and exactly one must lose it: %+v", race.w.claims)
	}

	f.Fuzz(func(t *testing.T, trust uint8, p0, s0 uint8, sub0 string, e0 uint8, em0 string, p1, s1 uint8, sub1 string, e1 uint8, em1 string,
		who, kind, foreignSel, stateSel uint8, sched []byte) {
		in := eclBuild(trust, p0, s0, sub0, e0, em0, p1, s1, sub1, e1, em1, who, kind, foreignSel, stateSel, sched)
		var obs *eclObs
		fuzzutil.Guard(t.Fatalf, "CompleteSAML x2", func() { obs = eclRun(in) })
		if msg := eclVerdict(in, obs); msg != "" {
			t.Fatalf("%s\ninput: %+v\nclaims: %+v sets: %+v audits: %+v sessions: %+v", msg, in, obs.w.claims, obs.w.sets, obs.w.audits, obs.w.sess)
		}
	})
}

// ---- red proof and pinned behaviour -----------------------------------------

func eclCloneObs(o *eclObs) *eclObs {
	w := *o.w
	w.accts = map[uint]*eclAcct{}
	for k, v := range o.w.accts {
		c := *v
		w.accts[k] = &c
	}
	w.sets = slices.Clone(o.w.sets)
	w.audits = slices.Clone(o.w.audits)
	w.sess = slices.Clone(o.w.sess)
	w.claims = slices.Clone(o.w.claims)
	for i := range w.fired {
		w.fired[i] = map[int]bool{}
		maps.Copy(w.fired[i], o.w.fired[i])
	}
	return &eclObs{w: &w, login: o.login}
}

// TestEclaimOracle_RedProof: the oracle is silent on the correct worlds and names every
// planted violation (planted in the OBSERVED world; the mutations of the code under
// test are recorded in the report, not here).
func TestEclaimOracle_RedProof(t *testing.T) {
	seqIn := eclBuild(3, 0, 0, "", 0, "", 0, 0, "", 0, "", 0, 0, 0, 0, nil)
	good := eclRun(seqIn)
	if msg := eclVerdict(seqIn, good); msg != "" {
		t.Fatalf("oracle rejects the correct sequential world: %s", msg)
	}
	raceIn := eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, 0, 0, 0, []byte{0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0})
	race := eclRun(raceIn)
	if msg := eclVerdict(raceIn, race); msg != "" {
		t.Fatalf("oracle rejects the correct race world (loser refused): %s", msg)
	}
	if race.login[0].err != nil || race.login[1].err == nil || len(race.w.sess) != 1 {
		t.Fatalf("race world is not the one this proof assumes: %+v %+v", race.login, race.w.sess)
	}
	type mut struct {
		name string
		base *eclObs
		in   eclIn
		do   func(*eclObs)
	}
	muts := []mut{
		{"account bound twice", good, seqIn, func(o *eclObs) {
			st := o.w.sets[0]
			st.fromProv, st.fromSub, st.fromExt = st.prov, st.sub, st.ext
			o.w.sets = append(o.w.sets, st)
		}},
		{"owner replaced by another subject", good, seqIn, func(o *eclObs) {
			st := o.w.sets[0]
			st.fromProv, st.fromSub, st.fromExt = st.prov, st.sub, st.ext
			st.sub, st.ext = "s2", "sso:corp:s2"
			o.w.sets = append(o.w.sets, st)
			o.w.claims = append(o.w.claims, eclClaimCall{login: 1, user: st.user, prov: "corp", sub: "s2", applied: true})
			o.w.audits = append(o.w.audits, eclAudit{typ: EventSSOLinked, user: st.user})
		}},
		{"binding without audit row", good, seqIn, func(o *eclObs) { o.w.audits = nil }},
		{"audit row without binding", good, seqIn, func(o *eclObs) { o.w.sets = nil }},
		{"binding nobody wrote", good, seqIn, func(o *eclObs) { o.w.claims = nil }},
		{"binding of another provider", good, seqIn, func(o *eclObs) {
			o.w.sets[0].prov, o.w.sets[0].ext, o.w.claims[0].prov = "other", "sso:other:s1", "other"
		}},
		{"binding drops a SCIM externalId", good, seqIn, func(o *eclObs) { o.w.sets[0].fromExt = eclVictimSCIM }},
		{"binding on untrusted email", good, func() eclIn { i := seqIn; i.trust = [2]bool{}; return i }(), func(*eclObs) {}},
		{"session for unbound account", good, seqIn, func(o *eclObs) { o.w.sess[0].ownerOK, o.w.sess[0].owner = false, eclOwner{} }},
		{"session for an account another subject owns", good, seqIn, func(o *eclObs) { o.w.sess[1].owner = eclOwner{"corp", "s2"} }},
		{"session for an account another provider owns", good, seqIn, func(o *eclObs) { o.w.sess[1].owner = eclOwner{"partner", "s1"} }},
		{"session for suspended account", good, seqIn, func(o *eclObs) { o.w.sess[0].state = AccountSuspended }},
		{"session for inactive account", good, seqIn, func(o *eclObs) { o.w.sess[0].active = false }},
		{"two sessions for one login", good, seqIn, func(o *eclObs) { o.w.sess = append(o.w.sess, o.w.sess[0]) }},
		{"session after a storage fault", good, seqIn, func(o *eclObs) { o.w.fired[0] = map[int]bool{eclFaultReadErr: true} }},
		{"claim loser logs in", race, raceIn, func(o *eclObs) {
			o.w.sess = append(o.w.sess, eclSess{login: 1, user: eclVictimID, ownerOK: true, owner: eclOwner{"corp", "s1"}, active: true, state: AccountActive})
			o.login[1] = eclLoginObs{}
		}},
		{"session for an account the assertion does not name", good, func() eclIn { i := seqIn; i.login[0].email = eclBoundEmail; return i }(), func(*eclObs) {}},
		{"subject-less session without its trusted email", good, func() eclIn {
			i := seqIn
			i.login[1].sub = ""
			i.login[1].email = ""
			return i
		}(), func(o *eclObs) { o.w.sess[1].owner = eclOwner{"corp", ""} }},
		{"result and store disagree", good, seqIn, func(o *eclObs) { o.login[0].session = false }},
		{"panic in a login", good, seqIn, func(o *eclObs) { o.login[1].panic = "boom" }},
		{"refusal names a binding", race, raceIn, func(o *eclObs) { o.login[1].err = errors.New("linked to " + o.w.acct(eclVictimID).ext) }},
		{"refusal names another account's email", race, raceIn, func(o *eclObs) { o.login[1].err = errors.New("see " + eclBoundEmail) }},
		{"refusal outside the known set", race, raceIn, func(o *eclObs) { o.login[1].err = errors.New("claim lost to a concurrent login") }},
	}
	for _, m := range muts {
		o := eclCloneObs(m.base)
		m.do(o)
		if eclVerdict(m.in, o) == "" {
			t.Errorf("oracle missed planted violation: %s", m.name)
		}
	}
}

// TestEclaimSeeds_Behaviour pins what the world does for the seed shapes (sessions
// per login, committed bindings), so a green run is not every login being refused.
func TestEclaimSeeds_Behaviour(t *testing.T) {
	race := []byte{0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0}
	for name, c := range map[string]struct {
		in       eclIn
		sessions [2]bool
		bindings int
		foreign  int
	}{
		// INFOSEC-SSO-BINDING-1: the same provider's other subject no longer enters
		// an account another subject owns (F2), so every shape where login 1
		// (corp s2) arrives after login 0's bind landed now refuses login 1.
		"sequential, same identity":      {eclBuild(3, 0, 0, "", 0, "", 0, 0, "", 0, "", 0, 0, 0, 0, nil), [2]bool{true, true}, 1, 0},
		"sequential, other subject":      {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, 0, 0, 0, nil), [2]bool{true, false}, 1, 0}, // INFOSEC-SSO-BINDING-1: was true,true (F2)
		"sequential, other provider":     {eclBuild(3, 0, 0, "", 0, "", 1, 0, "", 0, "", 0, 0, 0, 0, nil), [2]bool{true, false}, 1, 0},
		"race, same identity":            {eclBuild(3, 0, 0, "", 0, "", 0, 0, "", 0, "", 0, 0, 0, 0, race), [2]bool{true, true}, 1, 0},
		"race, other subject":            {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, 0, 0, 0, race), [2]bool{true, false}, 1, 0},
		"race, other provider":           {eclBuild(3, 0, 0, "", 0, "", 1, 0, "", 0, "", 0, 0, 0, 0, race), [2]bool{true, false}, 1, 0},
		"foreign winner, same identity":  {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultForeign, 0, 0, nil), [2]bool{true, false}, 1, 1},  // INFOSEC-SSO-BINDING-1: was true,true (F2)
		"foreign winner, other subject":  {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultForeign, 1, 0, nil), [2]bool{false, false}, 1, 1}, // INFOSEC-SSO-BINDING-1: was false,true (F2)
		"foreign winner, other provider": {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultForeign, 2, 0, nil), [2]bool{false, false}, 1, 1},
		"claim error":                    {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultClaimErr, 0, 0, nil), [2]bool{false, true}, 1, 0},
		"commit failure":                 {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultCommitErr, 0, 0, nil), [2]bool{false, true}, 1, 0},
		"lost commit ack":                {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultAckLost, 0, 0, nil), [2]bool{false, false}, 1, 0}, // INFOSEC-SSO-BINDING-1: was false,true (F2)
		"audit row refused":              {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultAuditErr, 0, 0, nil), [2]bool{false, true}, 1, 0},
		"re-read error":                  {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultReadErr, 0, 0, nil), [2]bool{false, false}, 1, 0},   // INFOSEC-SSO-BINDING-1: was false,true (F2)
		"re-read stale":                  {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultReadStale, 0, 0, nil), [2]bool{false, false}, 1, 0}, // INFOSEC-SSO-BINDING-1: was false,true (F2)
		"session write error":            {eclBuild(3, 0, 0, "", 0, "", 0, 1, "", 0, "", 0, eclFaultSessErr, 0, 0, nil), [2]bool{false, false}, 1, 0},   // INFOSEC-SSO-BINDING-1: was false,true (F2)
		// INFOSEC-SSO-BINDING-1 (new shapes): a SCIM account is bound once and keeps
		// its externalId, and another provider is then refused (F1); a legacy-only
		// owner is entered by its subject and refuses another provider; a
		// subject-less bind is upgraded once by the same provider's first subject.
		"SCIM victim, other provider":  {eclBuild(3, 0, 0, "", 0, "", 1, 0, "", 0, "", 0, 0, 0, 3, nil), [2]bool{true, false}, 1, 0},
		"legacy owner, other provider": {eclBuild(3, 0, 3, "", 1, "", 1, 3, "", 1, "", 0, 0, 0, 6, nil), [2]bool{true, false}, 0, 0},
		"subject-less, then subject":   {eclBuild(3, 0, 2, "", 0, "", 0, 0, "", 0, "", 0, 0, 0, 0, nil), [2]bool{true, true}, 2, 0},
		"subject, then subject-less":   {eclBuild(3, 0, 0, "", 0, "", 0, 2, "", 0, "", 0, 0, 0, 0, nil), [2]bool{true, false}, 1, 0},
	} {
		obs := eclRun(c.in)
		got := [2]bool{obs.login[0].session, obs.login[1].session}
		if got != c.sessions {
			t.Errorf("%s: sessions per login %v, want %v (errs: %v / %v)", name, got, c.sessions, obs.login[0].err, obs.login[1].err)
		}
		if len(obs.w.sets) != c.bindings {
			t.Errorf("%s: %d committed bindings, want %d: %+v", name, len(obs.w.sets), c.bindings, obs.w.sets)
		}
		if c.in.scim && len(obs.w.sets) > 0 && obs.w.acct(eclVictimID).ext != eclVictimSCIM {
			t.Errorf("%s: the SCIM victim's externalId became %q", name, obs.w.acct(eclVictimID).ext)
		}
		if msg := eclVerdict(c.in, obs); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
}
