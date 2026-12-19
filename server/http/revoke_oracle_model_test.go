package http

import (
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// Revocation-completeness model (ORACLE-REVOKE-1, docs/fuzzing/revoke-oracle.md).
//
// The model knows nothing about how the server decides; it records which
// principals and credentials a sequence of operations has revoked or
// restricted, and answers, per credential and access path, whether the server
// MUST refuse, MUST accept (non-vacuity: the probe can see a live credential),
// or may do either. It is driven by revoke_oracle_test.go and unit-tested on
// its own below the driver.

// rvPrincipal is one of the three accounts of the world. rvAdmin holds the
// admin role and is the only impersonator; rvTarget is the account rvAdmin
// impersonates; rvUser is an unrelated account with its own credentials.
type rvPrincipal int

const (
	rvAdmin rvPrincipal = iota
	rvTarget
	rvUser
	rvPrincipals
)

func (p rvPrincipal) String() string { return [...]string{"admin", "target", "user"}[p] }

type rvCredKind int

const (
	rvSession       rvCredKind = iota // ordinary login session of principal
	rvImpersonation                   // session acting as principal, started by actor
	rvPAT                             // personal access token of principal
)

func (k rvCredKind) String() string { return [...]string{"session", "impersonation", "pat"}[k] }

// rvPath is an access path a credential is probed on.
type rvPath int

const (
	rvPathHTTP      rvPath = iota // router, auth cache hit or slow path, protected endpoint
	rvPathHTTPAdmin               // router, endpoint that needs the admin role
	rvPathCore                    // core validator straight from storage, no cache
	rvPathReauth                  // impersonation re-check (the audit stream's ticker)
	rvPaths
)

func (p rvPath) String() string { return [...]string{"http", "http-admin", "core", "reauth"}[p] }

type rvExpect int

const (
	rvAny rvExpect = iota
	rvMustDeny
	rvMustAllow
)

func (e rvExpect) String() string { return [...]string{"any", "deny", "allow"}[e] }

// Documented staleness bounds the model allows after a revoking operation.
// Every other revocation is expected to take effect at once (grace 0).
const (
	// rvCeilingGrace: a role removal reaches an open impersonation session
	// through the impersonation ceiling re-check, cached for ceilingCacheTTL
	// (60 s, internal/core), and a positive auth-cache entry written just
	// before the ceiling entry lapses lives validTokenTTL (30 s) longer.
	rvCeilingGrace = 90 * time.Second
	// rvExpiryMargin: no "must accept" verdict from this distance before a
	// credential's own expiry on (second-granularity timestamps).
	rvExpiryMargin = 2 * time.Second
)

type rvCred struct {
	id        int
	kind      rvCredKind
	principal rvPrincipal // whom requests act as
	actor     rvPrincipal // who minted it (the admin, for impersonation)
	expiresAt time.Duration
	// deadAt is the virtual time from which every path must refuse; -1 = alive.
	deadAt time.Duration
	why    string
	token  string
	dbID   uint
}

type rvModel struct {
	now        time.Duration
	creds      []*rvCred
	suspended  [rvPrincipals]bool
	restricted [rvPrincipals]bool
	demoted    bool // rvAdmin lost the admin role
	demotedAt  time.Duration
}

func (m *rvModel) advance(d time.Duration) { m.now += d }

func (m *rvModel) mint(kind rvCredKind, principal, actor rvPrincipal, ttl time.Duration) *rvCred {
	c := &rvCred{id: len(m.creds), kind: kind, principal: principal, actor: actor, deadAt: -1}
	if ttl > 0 {
		c.expiresAt = m.now + ttl
	}
	m.creds = append(m.creds, c)
	return c
}

func (m *rvModel) kill(c *rvCred, at time.Duration, why string) {
	if c.deadAt < 0 || at < c.deadAt {
		c.deadAt, c.why = at, why
	}
}

// touches reports whether the credential is derived from p: p is the
// principal it acts as or the actor that started it.
func (c *rvCred) touches(p rvPrincipal) bool { return c.principal == p || c.actor == p }

// suspend: every credential derived from p is gone (sessions and PATs deleted).
func (m *rvModel) suspend(p rvPrincipal) {
	m.suspended[p] = true
	for _, c := range m.creds {
		if c.touches(p) {
			m.kill(c, m.now, "suspend "+p.String())
		}
	}
}

// restrict (forced password reset): p's own credentials stay authenticated but
// are confined to the account-setup endpoints; an impersonation session p
// started is gone, since p may not act as anyone else.
func (m *rvModel) restrict(p rvPrincipal) {
	m.restricted[p] = true
	for _, c := range m.creds {
		if c.kind == rvImpersonation && c.actor == p && c.principal != p {
			m.kill(c, m.now, "restrict impersonator "+p.String())
		}
	}
}

// revokeSessions: every session derived from p is gone; PATs survive.
func (m *rvModel) revokeSessions(p rvPrincipal) {
	for _, c := range m.creds {
		if c.kind != rvPAT && c.touches(p) {
			m.kill(c, m.now, "revoke sessions "+p.String())
		}
	}
}

// changePassword (with no session kept): every session derived from p and
// every PAT of p is gone, and p leaves a restricted state.
func (m *rvModel) changePassword(p rvPrincipal) {
	m.restricted[p] = false
	for _, c := range m.creds {
		if c.touches(p) {
			m.kill(c, m.now, "change password "+p.String())
		}
	}
}

// demote: rvAdmin loses the admin role. Its own credentials lose admin
// endpoints at once; an impersonation session it started is gone after the
// ceiling grace.
func (m *rvModel) demote() {
	if !m.demoted {
		m.demoted, m.demotedAt = true, m.now
	}
	for _, c := range m.creds {
		if c.kind == rvImpersonation && c.actor == rvAdmin {
			m.kill(c, m.now+rvCeilingGrace, "demote impersonator")
		}
	}
}

// mayStart reports whether a new credential of kind for principal can be
// minted by a caller that passed the server's own gates. A suspended principal
// gets nothing; impersonation needs a usable admin (the start endpoint sits
// behind the setup gate and the users.impersonate check) and a non-suspended
// target.
func (m *rvModel) mayStart(kind rvCredKind, principal rvPrincipal) bool {
	if m.suspended[principal] {
		return false
	}
	if kind == rvImpersonation {
		return !m.suspended[rvAdmin] && !m.restricted[rvAdmin] && !m.demoted
	}
	if kind == rvPAT {
		return !m.restricted[principal]
	}
	return true
}

// expect is the oracle: what path must answer for credential c now.
func (m *rvModel) expect(c *rvCred, path rvPath) rvExpect {
	if path == rvPathReauth && c.kind != rvImpersonation {
		return rvAny
	}
	if path == rvPathHTTPAdmin && c.principal != rvAdmin {
		return rvAny
	}
	if c.deadAt >= 0 && m.now >= c.deadAt {
		if path == rvPathReauth {
			// The re-check judges the admin side only; a session row deleted
			// under it is the core path's verdict.
			if m.suspended[rvAdmin] || m.restricted[rvAdmin] || m.demoted && m.now >= m.demotedAt+rvCeilingGrace {
				return rvMustDeny
			}
			return rvAny
		}
		return rvMustDeny
	}
	if c.expiresAt > 0 && m.now >= c.expiresAt-rvExpiryMargin {
		// Expiry is not a revocation (the clock-jump harness owns it), and a
		// refresh may have moved it; no verdict either way.
		return rvAny
	}
	if c.deadAt >= 0 {
		return rvAny // inside a documented grace window
	}
	confined := m.restricted[c.principal]
	switch path {
	case rvPathHTTP:
		if confined {
			return rvMustDeny
		}
		return rvMustAllow
	case rvPathHTTPAdmin:
		if confined || m.demoted {
			return rvMustDeny
		}
		if c.kind == rvImpersonation {
			return rvAny
		}
		return rvMustAllow
	case rvPathCore:
		return rvMustAllow // a restricted principal still authenticates
	case rvPathReauth:
		if m.demoted {
			return rvAny
		}
		return rvMustAllow
	}
	return rvAny
}

func (c *rvCred) String() string {
	return fmt.Sprintf("#%d %s of %s (by %s)", c.id, c.kind, c.principal, c.actor)
}

func TestRVModel_Expectations(t *testing.T) {
	type row struct {
		cred *rvCred
		path rvPath
		want rvExpect
	}
	check := func(t *testing.T, m *rvModel, rows []row) {
		t.Helper()
		for _, r := range rows {
			if got := m.expect(r.cred, r.path); got != r.want {
				t.Errorf("t=%v %s on %s: got %s, want %s", m.now, r.cred, r.path, got, r.want)
			}
		}
	}
	world := func() (*rvModel, *rvCred, *rvCred, *rvCred, *rvCred) {
		m := &rvModel{}
		adminSess := m.mint(rvSession, rvAdmin, rvAdmin, 24*time.Hour)
		adminPAT := m.mint(rvPAT, rvAdmin, rvAdmin, 0)
		imp := m.mint(rvImpersonation, rvTarget, rvAdmin, time.Hour)
		userSess := m.mint(rvSession, rvUser, rvUser, 24*time.Hour)
		return m, adminSess, adminPAT, imp, userSess
	}

	t.Run("live", func(t *testing.T) {
		m, as, ap, imp, us := world()
		check(t, m, []row{
			{as, rvPathHTTP, rvMustAllow}, {as, rvPathHTTPAdmin, rvMustAllow}, {as, rvPathCore, rvMustAllow}, {as, rvPathReauth, rvAny},
			{ap, rvPathHTTPAdmin, rvMustAllow}, {imp, rvPathHTTP, rvMustAllow}, {imp, rvPathHTTPAdmin, rvAny},
			{imp, rvPathReauth, rvMustAllow}, {us, rvPathHTTPAdmin, rvAny},
		})
	})
	t.Run("suspend admin ends everything it touches, forever", func(t *testing.T) {
		m, as, ap, imp, us := world()
		m.suspend(rvAdmin)
		m.advance(48 * time.Hour) // past every expiry: dead stays dead
		check(t, m, []row{
			{as, rvPathHTTP, rvMustDeny}, {as, rvPathCore, rvMustDeny}, {ap, rvPathHTTP, rvMustDeny},
			{imp, rvPathHTTP, rvMustDeny}, {imp, rvPathCore, rvMustDeny}, {imp, rvPathReauth, rvMustDeny},
			{us, rvPathHTTP, rvAny}, // expired, untouched
		})
		if m.mayStart(rvSession, rvAdmin) || m.mayStart(rvImpersonation, rvTarget) {
			t.Error("a suspended admin may not mint anything")
		}
	})
	t.Run("restrict admin confines its own credentials and ends impersonation", func(t *testing.T) {
		m, as, ap, imp, us := world()
		m.restrict(rvAdmin)
		check(t, m, []row{
			{as, rvPathHTTP, rvMustDeny}, {as, rvPathHTTPAdmin, rvMustDeny}, {as, rvPathCore, rvMustAllow},
			{ap, rvPathHTTP, rvMustDeny}, {ap, rvPathCore, rvMustAllow},
			{imp, rvPathHTTP, rvMustDeny}, {imp, rvPathCore, rvMustDeny}, {imp, rvPathReauth, rvMustDeny},
			{us, rvPathHTTP, rvMustAllow},
		})
		if m.mayStart(rvImpersonation, rvTarget) || m.mayStart(rvPAT, rvAdmin) || !m.mayStart(rvSession, rvAdmin) {
			t.Error("a restricted admin may sign in, but not impersonate or mint a token")
		}
	})
	t.Run("restrict target confines the impersonation session only", func(t *testing.T) {
		m, as, _, imp, _ := world()
		m.restrict(rvTarget)
		check(t, m, []row{{imp, rvPathHTTP, rvMustDeny}, {imp, rvPathCore, rvMustAllow}, {imp, rvPathReauth, rvMustAllow}, {as, rvPathHTTP, rvMustAllow}})
	})
	t.Run("suspend target: the admin side still passes the re-check", func(t *testing.T) {
		m, _, _, imp, _ := world()
		m.suspend(rvTarget)
		check(t, m, []row{{imp, rvPathHTTP, rvMustDeny}, {imp, rvPathCore, rvMustDeny}, {imp, rvPathReauth, rvAny}})
	})
	t.Run("revoke sessions keeps tokens", func(t *testing.T) {
		m, as, ap, imp, us := world()
		m.revokeSessions(rvAdmin)
		check(t, m, []row{{as, rvPathCore, rvMustDeny}, {imp, rvPathHTTP, rvMustDeny}, {ap, rvPathHTTP, rvMustAllow}, {us, rvPathHTTP, rvMustAllow}})
	})
	t.Run("password change ends sessions and tokens and lifts the restriction", func(t *testing.T) {
		m, as, ap, imp, _ := world()
		m.restrict(rvAdmin)
		m.changePassword(rvAdmin)
		fresh := m.mint(rvSession, rvAdmin, rvAdmin, 24*time.Hour)
		check(t, m, []row{{as, rvPathHTTP, rvMustDeny}, {ap, rvPathCore, rvMustDeny}, {imp, rvPathHTTP, rvMustDeny}, {fresh, rvPathHTTP, rvMustAllow}})
	})
	t.Run("demote: admin endpoints at once, impersonation after the ceiling grace", func(t *testing.T) {
		m, as, ap, imp, _ := world()
		m.demote()
		check(t, m, []row{
			{as, rvPathHTTP, rvMustAllow}, {as, rvPathHTTPAdmin, rvMustDeny}, {ap, rvPathHTTPAdmin, rvMustDeny},
			{imp, rvPathHTTP, rvAny}, {imp, rvPathReauth, rvAny},
		})
		m.advance(rvCeilingGrace)
		check(t, m, []row{{imp, rvPathHTTP, rvMustDeny}, {imp, rvPathCore, rvMustDeny}, {imp, rvPathReauth, rvMustDeny}})
		if m.mayStart(rvImpersonation, rvTarget) {
			t.Error("a demoted admin may not impersonate")
		}
	})
	t.Run("expiry is no verdict for a live credential", func(t *testing.T) {
		m, _, _, imp, _ := world()
		m.advance(time.Hour - time.Second)
		check(t, m, []row{{imp, rvPathHTTP, rvAny}})
	})
	t.Run("an earlier kill time wins", func(t *testing.T) {
		m, _, _, imp, _ := world()
		m.demote()
		m.suspend(rvAdmin)
		check(t, m, []row{{imp, rvPathHTTP, rvMustDeny}})
	})
}

// TestRVDecodeSeedsRoundTrip: every named sequence decodes to the operations
// and advances it was written with.
func TestRVDecodeSeedsRoundTrip(t *testing.T) {
	for name, seq := range rvNamedSequences {
		steps := rvDecode(synctestfuzz.Seed(seq...))
		if len(steps) != len(seq) {
			t.Fatalf("%s: %d steps decoded, want %d", name, len(steps), len(seq))
		}
		for i, s := range steps {
			if int(s.Op) != int(seq[i][0]) || s.Advance != rvAdvances[seq[i][2]] {
				t.Errorf("%s step %d: got op %d advance %v", name, i, s.Op, s.Advance)
			}
		}
	}
}
