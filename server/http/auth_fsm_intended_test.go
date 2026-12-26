package http

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
)

// The intended auth state machine, written from the design documents rather
// than from the code, for the subject account of auth_fsm_learn_test.go (a
// global admin with TOTP enrolled). Each transition carries the sentence it
// comes from. Where no document says anything the rule is "refused, no state
// change" (fail closed) and its source says "unspecified", so the diff shows
// which behaviour was never written down.
//
// Impersonation rules quote ADR-135 (session and impersonation lifecycle) part
// A2 where it says something, and the code where it does not. There is no
// docs/ file for ADR-025 (account lifecycle) or ADR-021 (sessions), although
// code cites both; those rules quote the threat model or the code comment that
// stands in for them.
const (
	srcLoginNoSession = `ADR-034: "When an MFA-enabled user passes the password step, /auth/login returns no session — {mfa_required: true, mfa_challenge}"`
	srcVerifyMints    = `ADR-034: "POST /auth/mfa/verify consumes the single-use, 5-minute, hashed challenge, verifies the TOTP (or a recovery) code, and only then mints the session"`
	srcWrongCodeBurns = `ADR-034: "One TOTP code attempt per challenge: a wrong code burns the challenge and the user re-authenticates"`
	srcLockout        = `AUTH-13: "the same per-account counter as a password login, refused while locked even with the right password" (harness pins 2 attempts, cooldown beyond any word)`
	srcCorrectClears  = `AUTH-13 test TestCurrentPassword_CorrectPasswordWorksAndClears: a correct password clears the counter`
	srcRefresh        = `AUTH-1: "Short-TTL access token ... individually listable/revocable"; refresh rotates a live session, nothing to rotate without one`
	srcLogout         = `AUTH-1: sessions "individually listable/revocable"; logout revokes the presented session`
	srcImpersonate    = `AUTH-10: "A separate short-lived session is issued (the admin's own session is untouched)"`
	srcImpNested      = `ADR-135 A2: "No nesting: starting from an impersonation session is refused (403)"`
	srcRestore        = `ADR-135 A2: "The HTTP end also restores the admin's stashed session cookie"; admin_impersonation.go: ending always clears the stash`
	srcNotImp         = `admin_impersonation.go (no ADR): ending when not impersonating is refused`
	srcForcedReset    = `account_state.go (ADR-025): "password_reset_required — admin forced a reset; restricted until changed"`
	srcResetEndsImp   = `impersonation.go ReauthorizeImpersonation: "A restricted admin (pending_first_login, password_reset_required) may use only the account-setup endpoints itself, so it may not act as anyone else either" (the impersonation session answers 401; the client keeps the stashed cookie)`
	srcLogoutEnded    = `handlers/auth.go Logout: logout sits outside authentication and deletes the presented session row; the forced reset refused the impersonation session (ReauthorizeImpersonation) without deleting its row, so one logout still succeeds`
	srcRestricted     = `account_state.go (ADR-025): "A restricted session authenticates but the auth middleware blocks every endpoint except the password-change / profile allowlist"`
	srcChangeClears   = `account_state.go (ADR-025): "Completing a password change clears the restriction back to active"`
	srcSetupOnly      = `account_setup.go (#3024): "A login that needs both steps gets a setup-only session" (only a setup-only session ends with setup; owing the reset alone keeps it)`
	srcChangeImp      = `router.go: /auth/change-password re-checks the CURRENT user's password (bob's while impersonating): the admin's password is wrong for bob`
	srcPATCreate      = `ADR-027: "a developer should be able to mint a long-lived token from the UI and use it as a bearer credential"`
	srcPATImp         = `ADR-135 A2: "An impersonation session cannot change factors, step up or create tokens" (router.go: POST /auth/tokens is behind BlockWhenImpersonating)`
	srcPATRevoke      = `ADR-027: "a revoked PAT is denied on the very next request"`
	srcPATOwn         = `ADR-027: "then revoke it themselves" (own tokens only; bob cannot revoke the admin's)`
	srcNeedsSession   = `router.go: an /api/v1 route needs an authenticated session`
	srcUnspecified    = `unspecified: assumed refused, no state change (fail closed)`
)

// Reviewed amendments: behaviour the learner showed that the review judged
// intended, each with the code that states the intent. The reviewed model
// (intendedStep with reviewed=true) applies them; authFSMTriage marks a
// difference "explain" exactly when the reviewed model predicts the learned
// output, so the triage is computed, not hand-labelled.
const (
	revMFAFailCounts   = `review D3, mfa.go VerifyMFALogin: "count the failed second factor toward the lockout"`
	revPasswordNoClear = `review D4, auth.go Login: "Deliberately do NOT clear the accumulated lockout state here" (MFA completion clears it)`
	revImpNoRefresh    = `review D5, AUTH-10: the impersonation session is a separate short-lived session; refresh rotates real sessions only`
	revChangeRevokes   = `review D6, account.go revokePATsAfterPasswordChange: a password change revokes every PAT of the user`
	revRevokeIdem      = `review D7: revoking an already revoked PAT the caller owns is idempotent (2xx)`
	revChangeKeepsLock = `review D8, account.go ChangePassword: "with a second factor enrolled, a correct password plus a refused new password must not wipe the count"`
)

type sessKind int

const (
	sessAnon sessKind = iota
	sessFull          // the subject's own session (restricted while reset is pending)
	sessImp           // impersonating bob, admin session stashed
)

// intendedState is the abstract state the intended model tracks.
type intendedState struct {
	sess    sessKind
	chal    bool // the client holds an unconsumed MFA challenge
	fails   int  // failed password checks; fsmLockoutAttempts means locked
	reset   bool // password_reset_required is pending
	stash   bool // the client holds the stashed admin session cookie
	livePAT bool // the client holds a live (unrevoked) PAT
	heldPAT bool // reviewed model only: the client holds the id of a PAT it created
	// endedImp: the client still holds the impersonation session cookie the
	// admin's forced reset ended; refused on every authenticated route, but its
	// row exists until a logout deletes it.
	endedImp bool
}

func (s intendedState) locked() bool { return s.fails >= fsmLockoutAttempts }

func (s intendedState) name() string {
	n := [...]string{"anon", "full", "imp"}[s.sess]
	if s.sess == sessFull && s.reset {
		n = "restricted"
	} else if s.reset {
		n += ",reset"
	}
	if s.chal {
		n += ",chal"
	}
	if s.fails > 0 {
		n += fmt.Sprintf(",fail%d", s.fails)
	}
	if s.stash {
		n += ",stash"
	}
	if s.livePAT {
		n += ",pat"
	}
	if s.endedImp {
		n += ",ended"
	}
	return n
}

// label is the probe observation the intended model predicts.
func (s intendedState) label() string {
	l := "anon"
	switch s.sess {
	case sessFull:
		l = "admin"
		if s.reset {
			l += "+setup"
		}
	case sessImp:
		l = "imp-bob"
	}
	if s.stash {
		l += "+stash"
	}
	return l
}

// intendedStep is the intended model as rules: (state, symbol) -> (next
// state, status class, source).
func intendedStep(s intendedState, sym string, reviewed bool) (intendedState, string, string) {
	ok := func(n intendedState, src string) (intendedState, string, string) { return n, "2xx", src }
	no := func(src string) (intendedState, string, string) { return s, "4xx", src }
	n := s
	switch sym {
	case symLoginOK:
		if s.locked() {
			return no(srcLockout)
		}
		if reviewed {
			n.chal = true
			return ok(n, srcLoginNoSession+"; "+revPasswordNoClear)
		}
		n.chal, n.fails = true, 0
		return ok(n, srcLoginNoSession+"; "+srcCorrectClears)
	case symLoginBad:
		if !s.locked() {
			n.fails++
		}
		return n, "4xx", srcLockout
	case symMFAOK:
		if !s.chal {
			return no(srcVerifyMints)
		}
		if s.locked() {
			return no(srcUnspecified)
		}
		n.chal, n.sess, n.endedImp = false, sessFull, false
		if reviewed {
			n.fails = 0
			return ok(n, srcVerifyMints+"; "+revPasswordNoClear)
		}
		return ok(n, srcVerifyMints)
	case symMFAFail:
		n.chal = false
		if reviewed && s.chal && !s.locked() {
			n.fails++
			return n, "4xx", srcWrongCodeBurns + "; " + revMFAFailCounts
		}
		return n, "4xx", srcWrongCodeBurns
	case symRefresh:
		if s.sess == sessAnon {
			return no(srcRefresh)
		}
		if reviewed && s.sess == sessImp {
			return no(revImpNoRefresh)
		}
		return ok(n, srcRefresh)
	case symLogout:
		if s.sess == sessAnon {
			if s.endedImp {
				n.endedImp = false
				return ok(n, srcLogoutEnded)
			}
			return no(srcLogout)
		}
		n.sess = sessAnon
		return ok(n, srcLogout)
	case symImpersonate:
		switch {
		case s.sess == sessImp:
			return no(srcImpNested)
		case s.sess != sessFull:
			return no(srcNeedsSession)
		case s.reset:
			return no(srcRestricted)
		}
		n.sess, n.stash = sessImp, true
		return ok(n, srcImpersonate)
	case symRestore:
		if s.sess != sessImp {
			return no(srcNotImp)
		}
		n.sess, n.stash = sessFull, false
		return ok(n, srcRestore)
	case symForcedReset:
		n.reset = true
		if s.sess == sessImp {
			// The impersonation session ends; the stash stays, and restore is
			// then refused like any restore without an impersonation (#5906).
			n.sess, n.endedImp = sessAnon, true
			return ok(n, srcForcedReset+"; "+srcResetEndsImp)
		}
		return ok(n, srcForcedReset)
	case symChangePassword:
		switch s.sess {
		case sessAnon:
			return no(srcNeedsSession)
		case sessImp:
			return no(srcChangeImp)
		}
		if s.locked() {
			return no(srcLockout)
		}
		n.reset = false
		if reviewed {
			// The subject has TOTP enrolled, so the lockout count survives.
			src := srcChangeClears + "; " + revChangeKeepsLock
			if s.reset {
				src += "; " + srcSetupOnly
			}
			if s.livePAT {
				n.livePAT = false
				src += "; " + revChangeRevokes
			}
			return ok(n, src)
		}
		n.fails = 0
		if s.reset {
			return ok(n, srcChangeClears+"; "+srcSetupOnly)
		}
		return ok(n, srcCorrectClears)
	case symPATCreate:
		switch {
		case s.sess == sessImp:
			return no(srcPATImp)
		case s.sess != sessFull:
			return no(srcNeedsSession)
		case s.reset:
			return no(srcRestricted)
		}
		n.livePAT, n.heldPAT = true, reviewed
		return ok(n, srcPATCreate)
	case symPATRevoke:
		switch {
		case s.sess == sessImp:
			return no(srcPATOwn)
		case s.sess != sessFull:
			return no(srcNeedsSession)
		case s.reset:
			return no(srcRestricted)
		case reviewed && s.heldPAT && !s.livePAT:
			return ok(n, revRevokeIdem)
		case !s.livePAT:
			return no(srcPATRevoke)
		}
		n.livePAT = false
		return ok(n, srcPATRevoke)
	case symUsePAT:
		// use-pat has its own output shape (see fsmClient.step).
		return s, "", ""
	}
	panic("intendedStep: unknown symbol " + sym)
}

// usePATOutput is the intended answer to a bearer PAT on GET /auth/profile.
func usePATOutput(s intendedState) (string, string) {
	if !s.livePAT {
		return "4xx=anon", srcPATRevoke
	}
	if s.reset {
		return "2xx=admin+setup", srcRestricted
	}
	return "2xx=admin", srcPATCreate
}

// intendedAuthFSM builds the intended machine by exploring intendedStep from
// the initial state breadth-first in alphabet order (deterministic numbering).
func intendedAuthFSM() *mealy.Machine { return buildAuthFSM(false) }

// reviewedAuthFSM is the intended model plus the reviewed amendments.
func reviewedAuthFSM() *mealy.Machine { return buildAuthFSM(true) }

func buildAuthFSM(reviewed bool) *mealy.Machine {
	m := &mealy.Machine{Inputs: authFSMInputs}
	ids := map[intendedState]int{}
	var queue []intendedState
	add := func(s intendedState) int {
		if id, ok := ids[s]; ok {
			return id
		}
		id := len(m.Names)
		ids[s] = id
		m.Names = append(m.Names, s.name())
		m.Next = append(m.Next, make([]int, len(authFSMInputs)))
		m.Out = append(m.Out, make([]string, len(authFSMInputs)))
		m.Source = append(m.Source, make([]string, len(authFSMInputs)))
		queue = append(queue, s)
		return id
	}
	add(intendedState{})
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		from := ids[s]
		for a, sym := range authFSMInputs {
			next, out, src := s, "", ""
			if sym == symUsePAT {
				out, src = usePATOutput(s)
				out += "/" + s.label()
			} else {
				var class string
				next, class, src = intendedStep(s, sym, reviewed)
				out = class + "/" + next.label()
			}
			to := add(next)
			m.Next[from][a], m.Out[from][a], m.Source[from][a] = to, out, src
		}
	}
	return m
}

var reviewedMachine = reviewedAuthFSM()

// authFSMTriage: a difference the reviewed model explains (it predicts the
// learned output on the same replay) is intended and the model should be
// updated; anything else stays a candidate finding.
func authFSMTriage(d mealy.Difference) (mealy.Verdict, string) {
	if d.Kind == mealy.ExtraState || d.Kind == mealy.MissingState {
		return mealy.VerdictCandidate, "state difference: read with the transition differences on the same replay"
	}
	_, end := reviewedMachine.Run(d.Word[:len(d.Word)-1])
	a := d.Word[len(d.Word)-1]
	if reviewedMachine.Out[end][a] == d.Learned {
		return mealy.VerdictExplain, reviewedMachine.Source[end][a]
	}
	return mealy.VerdictCandidate, "not explained by the reviewed amendments"
}
