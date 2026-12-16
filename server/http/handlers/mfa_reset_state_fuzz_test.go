// mfa_reset_state_fuzz_test.go — EMFA2 hostile state-machine fuzz of the online two-admin
// MFA reset (RECOVERY-MFA-RESET-1): POST /mfa-reset-requests, .../{id}/approve,
// .../{id}/cancel and GET /mfa-reset-requests, over a real chi router, the real handlers,
// the real core and a real SQLite store (the mfaResetHandlerWorld fixture plus a third
// admin, a plain user and an IdP-managed user).
//
// A program is up to 8 operations (request / approve / cancel / list / advance the pinned
// clock / suspend-toggle a user / grant-revoke an admin role) by one of ten actors, with
// hostile references, ids, codes and bodies. The oracles read the STORED rows (users,
// requests, audit events) before and after every operation; the response status only
// selects which rule applies:
//
//	R1 RESET-ONLY-BY-APPROVAL  a user's credential state (MFA, passkeys, enrolment flag, password
//	                           hash, account state, live PATs) changes only on an approve that
//	                           answered 200, and only the request's target changes.
//	R2 DUAL-CONTROL            an approve 200 needs a stored pending request whose expiry is still
//	                           in the future, an approver that is neither requester nor target,
//	                           a human global admin, active, holding a second factor, a still
//	                           active admin requester, a still valid target (local, active, not
//	                           an admin), and a valid not previously accepted TOTP code (the
//	                           account password alone never authorises).
//	R3 REQUEST                 a request 201 adds exactly one pending row for the resolved target,
//	                           by a human admin with a second factor, expiring at clock+24h, with
//	                           no other live request for that target and a second eligible
//	                           approver; every other outcome adds no row.
//	R4 CANCEL                  a cancel 200 turns exactly that pending row into cancelled, by a
//	                           human admin; it never touches a user.
//	R5 ROW MONOTONE            a request row moves only pending->approved|cancelled, by the
//	                           matching operation; a decided row never changes again (single
//	                           use); an expired or cancelled request never becomes approved;
//	                           at most one live request per target.
//	R6 HOSTILE ID/BODY         an id that is not a run of ASCII digits with a value in
//	                           1..2^32-1 answers 400 and changes nothing; an approve or request
//	                           that changed state came from a body whose first JSON value is an
//	                           object, with the supplied code/user among its members.
//	R7 AUDIT                   every request, approve (approved + mfa.reset rows) and cancel that
//	                           succeeded left its audit row; an mfa.reset row exists only for an
//	                           approve 200; a refused approval of a pending-or-decided request by
//	                           an eligible approver left a DENIED mfa.reset_approved row; the
//	                           one-time password appears in no audit row.
//	R8 NO-5XX / LIST           no operation answers 5xx on a healthy store; list changes nothing,
//	                           admits only human admins, and reports the effective status
//	                           (pending | expired | approved | cancelled) the clock implies.
//
// Not verified: the route gate (RequirePermission users.write; covered by server/authzdiff
// V5EXT8/9, which is a route-vs-core differential and says in its INVARIANTS note that it does
// not cover status transitions, the self-approval refusal, expiry or anti-replay); a suspended
// admin REQUESTING (the auth middleware stops a suspended principal before the handler, and
// this fixture calls the handlers behind it); real multi-replica races (one connection, one
// process); Postgres; the notification fan-out; the CLI/host-command path; "another tenant":
// this data model has no org/tenant column on users or requests, so the hostile ids stand for
// absent, machine-identity, IdP-managed and non-admin accounts; the boundary reading "a request
// is expired at now == expires_at" is the code's own documented one, not an independent one.
package handlers

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// ---------- program ----------

type fzKind byte

const (
	fzRequest fzKind = iota
	fzApprove
	fzCancel
	fzList
	fzClock
	fzSuspend
	fzAdmin
	fzNumKinds
)

// fzOp is one decoded operation; the index fields select from the tables below.
type fzOp struct {
	kind    fzKind
	actor   int // index into fzActors
	arg     int // kind-specific: user ref / clock delta / toggled user
	code    int
	id      int
	body    int
	reason  int
	verBy   int
	rawBody []byte
}

var fzNames = []string{"A", "B", "C", "T", "N", "E"}

const (
	fzA = iota
	fzB
	fzC
	fzT
	fzN
	fzE
	fzMachine // A's id, but a machine credential
	fzZero    // user id 0
	fzGhost   // an id with no row
	fzAnon    // no principal in the context
	fzNumActors
)

var fzRefs = []string{"target", "3", " target ", "TARGET", "admin", "1", "admin-b", "target@example.com", "TARGET@EXAMPLE.COM",
	"ext", "plain", "0", "-3", "4294967299", "3.0", "+3", "0x3", "03", "", "   ", "nobody", "target\x00", "t'; DROP TABLE users;--", "../3",
	"\u202etarget", "99999"}

var fzVerifiedBy = []string{"video", "in_person", "ticket", "other", "", "VIDEO", "video ", "phone", "video\x00"}
var fzReasons = []string{"lost phone", "", "   ", " padded ", strings.Repeat("r", 5000), "\u202e\x00evil", "line\r\nbreak"}
var fzIDs = []string{"", "0", "00", "01", "+1", "-1", "1.0", "1e0", "0x1", "4294967296", "4294967297", "18446744073709551617", "99999",
	"%D9%A1", "1%20", "%201", "1%0A", "%31", "2", "3"}
var fzClockDeltas = []time.Duration{0, time.Nanosecond, time.Second, 31 * time.Second, time.Hour, 12 * time.Hour,
	24*time.Hour - time.Nanosecond, 24 * time.Hour, 25 * time.Hour, 48 * time.Hour}

const fzMaxOps = 8

// decodeFZProgram: byte 0 selects the op count (1..8), then 9 bytes per op, the rest is the raw body.
func decodeFZProgram(data []byte) []fzOp {
	at := func(i int) int {
		if i < len(data) {
			return int(data[i])
		}
		return 0
	}
	n := at(0)%fzMaxOps + 1
	ops := make([]fzOp, n)
	pos := 1
	for i := range ops {
		ops[i] = fzOp{kind: fzKind(at(pos) % int(fzNumKinds)), actor: at(pos+1) % fzNumActors, arg: at(pos + 2), code: at(pos + 3),
			id: at(pos + 4), body: at(pos + 5), reason: at(pos + 6), verBy: at(pos + 7)}
		pos += 8
	}
	if pos < len(data) {
		raw := data[pos:]
		if len(raw) > 4096 {
			raw = raw[:4096]
		}
		for i := range ops {
			ops[i].rawBody = raw
		}
	}
	return ops
}

// ---------- world ----------

type mfaFuzzWorld struct {
	*mfaResetHandlerWorld
	c, n, e  *models.User
	router   http.Handler
	cur      *customMiddleware.UserContext
	startNow time.Time
	tables   []string
	adminRID uint
	mutant   string
	hasSeq   bool
}

func newMFAFuzzWorld(tb testing.TB, mutant string) *mfaFuzzWorld {
	tb.Helper()
	clock := &mfaStepClock{now: time.Now().UTC().Truncate(30 * time.Second).Add(5 * time.Second)}
	base := newMFAResetHandlerWorldAt(tb, clock)
	w := &mfaFuzzWorld{mfaResetHandlerWorld: base, mutant: mutant, startNow: clock.now}
	ctx := context.Background()
	roleIDs, err := base.st.GetUserRoleIDsAt(ctx, base.a.ID, corestorage.Scope{})
	require.NoError(tb, err)
	w.adminRID = roleIDs[0]
	mk := func(name string) *models.User {
		u, err := base.cs.CreateUser(ctx, &core.CreateUserRequest{Username: name, Email: name + "@example.com", DisplayName: name, Password: "Tr1cky-Passphrase-For-Tests!"})
		require.NoError(tb, err)
		return u
	}
	w.c, w.n, w.e = mk("admin-c"), mk("plain"), mk("ext")
	require.NoError(tb, base.st.AssignRole(ctx, w.c.ID, w.adminRID, corestorage.Scope{}))
	_, secret, err := base.cs.BeginMFAEnrollment(ctx, w.c.ID)
	require.NoError(tb, err)
	base.secrets[w.c.ID] = secret
	code, err := totp.GenerateCode(secret, clock.peek())
	require.NoError(tb, err)
	_, err = base.cs.ActivateMFA(ctx, w.c.ID, code, "Tr1cky-Passphrase-For-Tests!", "")
	require.NoError(tb, err)
	require.NoError(tb, base.st.DB().Model(&models.User{}).Where("id = ?", w.e.ID).Update("external_id", "idp-ext").Error)
	_, err = base.st.CreatePersonalAccessToken(ctx, &models.PersonalAccessToken{UserID: w.target.ID, Name: "ci", TokenHash: "target-pat"})
	require.NoError(tb, err)

	uh, err := NewUserHandler(base.cs)
	require.NoError(tb, err)
	old := defaultUserHandler
	defaultUserHandler = uh
	cl, ok := tb.(interface{ Cleanup(func()) })
	require.True(tb, ok)
	cl.Cleanup(func() { defaultUserHandler = old })

	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, rq *http.Request) {
			if w.cur != nil {
				rq = rq.WithContext(context.WithValue(rq.Context(), customMiddleware.GetUserContextKey(), w.cur))
			}
			next.ServeHTTP(rw, rq)
		})
	})
	r.Get("/api/v1/mfa-reset-requests", ListMFAResetRequests)
	r.Post("/api/v1/mfa-reset-requests", RequestMFAReset)
	r.Post("/api/v1/mfa-reset-requests/{id}/approve", ApproveMFAReset)
	r.Post("/api/v1/mfa-reset-requests/{id}/cancel", CancelMFAReset)
	w.router = r

	var names []string
	require.NoError(tb, base.st.DB().Raw("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").Scan(&names).Error)
	for _, t := range names {
		require.NoError(tb, base.st.DB().Exec("CREATE TABLE kxsnap_"+t+" AS SELECT * FROM "+t).Error) // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- t comes from sqlite_master
	}
	if err := base.st.DB().Exec("CREATE TABLE kxsnap_sqlite_sequence AS SELECT * FROM sqlite_sequence").Error; err == nil {
		w.hasSeq = true // AUTOINCREMENT counters are part of the state: ids must restart
	}
	w.tables = names
	return w
}

// reset restores every table from its snapshot and the clock to its start.
func (w *mfaFuzzWorld) reset(tb testing.TB) {
	tb.Helper()
	db := w.st.DB()
	require.NoError(tb, db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("PRAGMA defer_foreign_keys = ON").Error; err != nil {
			return err
		}
		for _, t := range w.tables {
			if err := tx.Exec("DELETE FROM " + t).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- fixed table list
				return err
			}
			if err := tx.Exec("INSERT INTO " + t + " SELECT * FROM kxsnap_" + t).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- fixed table list
				return err
			}
		}
		if w.hasSeq {
			if err := tx.Exec("DELETE FROM sqlite_sequence").Error; err != nil {
				return err
			}
			return tx.Exec("INSERT INTO sqlite_sequence SELECT * FROM kxsnap_sqlite_sequence").Error
		}
		return nil
	}))
	w.clock.mu.Lock()
	w.clock.now = w.startNow
	w.clock.mu.Unlock()
}

func (w *mfaFuzzWorld) user(i int) *models.User {
	return []*models.User{w.a, w.b, w.c, w.target, w.n, w.e}[i]
}

func (w *mfaFuzzWorld) uid(actor int) (id uint, machine bool, anon bool) {
	switch {
	case actor <= fzE:
		return w.user(actor).ID, false, false
	case actor == fzMachine:
		return w.a.ID, true, false
	case actor == fzZero:
		return 0, false, false
	case actor == fzGhost:
		return 9999, false, false
	}
	return 0, false, true
}
