package core

// EWA1 target: the glue in FinishWebAuthnLoginPending (second factor after the
// password step) and FinishWebAuthnPasswordlessLoginPending between a verified
// assertion, the stored challenge / ceremony row and the session mint.
//
// Inventory. The HTTP handlers parse the ceremony bytes (server/http/handlers/
// webauthnparse has its own targets) and hand the parsed value plus the opaque
// tokens to core. Core then: consumes the MFA challenge (login only), consumes the
// ceremony row, compares the row's purpose and user, loads the user and its
// non-disabled credentials, gates on account state, asks the relying party to
// validate the assertion, rejects a signature-counter regression (clone), writes
// the advanced counter back and mints the session. The relying party's cryptography
// (signature, origin, challenge compare, flags) is replaced by a stub whose verdict
// the harness chooses from the fuzzed assertion fields; everything this target finds
// is therefore in keyorix's own code (or in the stub's stated contract, below).
//
// The world is real: a SQLite database with the real LocalStorage (single-use
// consumption, counter advance, sessions), so consumption and counters are
// observed in the rows, not in a mock. Per input: two users (a target U0, another
// U1) with credentials, and a program of up to 24 operations: issue a password-step
// challenge, begin a login ceremony, begin a passwordless ceremony, finish either
// with any challenge / ceremony token (issued, replayed, garbage) and any assertion
// (credential of U0, U0's second one, U1's, unknown; counter relative to the stored
// one; signature, key, user-verification, presence, challenge-binding flags; the
// user handle), advance the clock, change the account state.
//
// Oracle (specification, kept independent of the code: it is a transition model of
// the rows, not a copy of the Finish functions). After every finish:
//   - a session row exists for user U afterwards (and nowhere else) only if the
//     MFA challenge was issued by this server, unused and unexpired, the ceremony
//     row was issued for THIS ceremony type, unused and unexpired and (login) for
//     the same user as the challenge, U is active and not blocked, the stub
//     accepted an assertion made with a credential U owns, enabled, with the
//     matching key, against the consumed ceremony's challenge, and the counter did
//     not go backwards (equal or lower, except 0/0, is a clone: no session, the
//     credential becomes disabled);
//   - conversely a finish meeting all of that DID mint (anti-vacuity: the oracle is
//     an equivalence, so a code path that refuses a valid login is also reported);
//   - single use: every challenge or ceremony row ends used exactly when the model
//     says (the challenge is consumed first and the ceremony row only when the
//     challenge was valid; a refused ceremony row stays unused; a passwordless
//     finish consumes the ceremony row before it checks its purpose), so a replay of
//     the same pair never mints a second session;
//   - the stored counter changes only on a successful, non-clone verification and
//     then becomes the asserted value; a failed attempt leaves it untouched; a clone
//     verdict disables the credential and leaves the counter;
//   - failure text: a refused passwordless finish never contains the account's
//     username or e-mail (no enumeration of accounts through the error string).
//
// Reading taken: a row is expired once now >= expires_at (the store's predicate is
// expires_at > now), the same one-instant convention as the SAML target.
//
// NOT verified here: the real relying party (signature, rpIdHash, origin, challenge
// compare, user-presence/user-verification flags are the stub's contract: it
// requires UP and UV; core never reads those flags, so a regression in the adapter
// that stops requiring them is invisible to this target); the stub also does NOT
// check a ceremony's kind or bound user (the real library does), so core's own
// purpose/user comparison is the only thing standing here; the HTTP transport and
// its per-IP budget; concurrent finishes (one goroutine); lockout counters and the
// password-expiry gate (policy off); SSO-managed accounts; audit rows and
// notifications (only the session/consumption/counter outcome is judged); whether
// two ceremonies of the same user can both be open (allowed by design).

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"gorm.io/gorm"
)

// ---- stub relying party -------------------------------------------------

// ewaCred is the stub's stored credential. The JSON shape keeps the counter where
// the storage layer reads it (authenticator.signCount).
type ewaCred struct {
	ID            []byte `json:"id"`
	PubKey        string `json:"pubKey"`
	Authenticator struct {
		SignCount uint32 `json:"signCount"`
	} `json:"authenticator"`
}

type ewaSession struct {
	Challenge string `json:"challenge"`
	Kind      string `json:"kind"`
}

// ewaAssertion is the parsed assertion the harness hands to core. It is what the
// fuzzer controls; the stub derives its verdict from it.
type ewaAssertion struct {
	CredID    []byte
	PubKey    string // the key the authenticator signed with
	Challenge string // the challenge the authenticator signed
	Counter   uint32
	SigValid  bool
	UV, UP    bool
	Handle    []byte // user handle (passwordless)
}

type ewaRP struct {
	seq       atomic.Int64
	lastChall string
	validated int // ValidateLogin / ValidatePasskeyLogin calls
	cloneSeen bool
}

func (r *ewaRP) DecodeCredential(blob []byte) (ports.WebAuthnCredential, error) {
	var c ewaCred
	if err := json.Unmarshal(blob, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *ewaRP) DecodeSession(data []byte) (ports.WebAuthnSession, error) {
	var s ewaSession
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (r *ewaRP) newSession(kind string) *ewaSession {
	r.lastChall = fmt.Sprintf("ewa-chall-%d", r.seq.Add(1))
	return &ewaSession{Challenge: r.lastChall, Kind: kind}
}

func (r *ewaRP) BeginRegistration(ports.WebAuthnUser) (json.RawMessage, ports.WebAuthnSession, error) {
	return nil, nil, errors.New("ewa: unused")
}

func (r *ewaRP) FinishRegistration(ports.WebAuthnUser, ports.WebAuthnSession, ports.WebAuthnParsed) (ports.WebAuthnVerified, error) {
	return ports.WebAuthnVerified{}, errors.New("ewa: unused")
}

func (r *ewaRP) BeginLogin(ports.WebAuthnUser) (json.RawMessage, ports.WebAuthnSession, error) {
	return json.RawMessage(`{}`), r.newSession("login"), nil
}

func (r *ewaRP) BeginPasskeyLogin() (json.RawMessage, ports.WebAuthnSession, error) {
	return json.RawMessage(`{}`), r.newSession("passwordless"), nil
}

// check is the stub's whole verdict, written from the WebAuthn contract: the
// credential must be one of u's usable credentials, signed with its stored key,
// over this ceremony's challenge, with presence and verification set. The counter
// rule is the library's UpdateCounter (equal or lower is a clone unless both zero).
func (r *ewaRP) check(u ports.WebAuthnUser, sess ports.WebAuthnSession, parsed ports.WebAuthnParsed) (ports.WebAuthnVerified, error) {
	r.validated++
	a, ok := parsed.(*ewaAssertion)
	if !ok || a == nil {
		return ports.WebAuthnVerified{}, errors.New("ewa: not an assertion")
	}
	s, ok := sess.(*ewaSession)
	if !ok {
		return ports.WebAuthnVerified{}, errors.New("ewa: not a session")
	}
	var found *ewaCred
	for _, c := range u.Credentials {
		if ec, ok := c.(*ewaCred); ok && string(ec.ID) == string(a.CredID) {
			found = ec
			break
		}
	}
	switch {
	case found == nil:
		return ports.WebAuthnVerified{}, errors.New("ewa: credential not owned by the user")
	case !a.SigValid || a.PubKey != found.PubKey:
		return ports.WebAuthnVerified{}, errors.New("ewa: bad signature")
	case a.Challenge != s.Challenge:
		return ports.WebAuthnVerified{}, errors.New("ewa: challenge mismatch")
	case !a.UP || !a.UV:
		return ports.WebAuthnVerified{}, errors.New("ewa: user presence/verification missing")
	}
	upd := *found
	clone := a.Counter <= found.Authenticator.SignCount && (a.Counter != 0 || found.Authenticator.SignCount != 0)
	if clone {
		r.cloneSeen = true
	} else {
		upd.Authenticator.SignCount = a.Counter
	}
	return ports.WebAuthnVerified{ID: upd.ID, SignCount: upd.Authenticator.SignCount, CloneWarning: clone, Credential: &upd}, nil
}

func (r *ewaRP) ValidateLogin(u ports.WebAuthnUser, sess ports.WebAuthnSession, parsed ports.WebAuthnParsed) (ports.WebAuthnVerified, error) {
	return r.check(u, sess, parsed)
}

func (r *ewaRP) ValidatePasskeyLogin(resolve func(rawID, userHandle []byte) (ports.WebAuthnUser, error), sess ports.WebAuthnSession, parsed ports.WebAuthnParsed) (ports.WebAuthnVerified, error) {
	a, ok := parsed.(*ewaAssertion)
	if !ok || a == nil {
		return ports.WebAuthnVerified{}, errors.New("ewa: not an assertion")
	}
	u, err := resolve(a.CredID, a.Handle)
	if err != nil {
		// The real library folds the handler's text into its own error.
		return ports.WebAuthnVerified{}, fmt.Errorf("Failed to lookup Client-side Discoverable Credential: %w", err)
	}
	if string(u.ID) != string(a.Handle) {
		return ports.WebAuthnVerified{}, errors.New("ewa: user handle mismatch")
	}
	return r.check(u, sess, parsed)
}

// ---- world ---------------------------------------------------------------

var (
	ewaDBOnce sync.Once
	ewaDB     *gorm.DB
	ewaExec   atomic.Int64
)

// ewaTables: every table of the world. ewaNewWorld empties all of them, so rows
// never pile up across inputs (a growing shared database made each input slower
// than the last and wasted most of a long fuzz run).
var ewaTables = []any{&models.User{}, &models.Session{}, &models.AuditEvent{},
	&models.MFAChallenge{}, &models.WebAuthnCredential{}, &models.WebAuthnSession{}, &models.Notification{},
	&models.MFAStepupToken{}, &models.MFAStepUpGrant{},
	&models.Role{}, &models.Permission{}, &models.UserRole{}, &models.RolePermission{}}

func ewaDatabase() *gorm.DB {
	ewaDBOnce.Do(func() {
		db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
		if err != nil {
			panic(err)
		}
		sqlDB, err := db.DB()
		if err != nil {
			panic(err)
		}
		sqlDB.SetMaxOpenConns(1) // ":memory:" is per connection
		if err := db.AutoMigrate(ewaTables...); err != nil {
			panic(err)
		}
		ewaDB = db
	})
	return ewaDB
}

// ewaReset deletes every row of the world (hard delete: users are soft-deleted
// by default).
func ewaReset(db *gorm.DB) {
	for _, m := range ewaTables {
		if err := db.Session(&gorm.Session{AllowGlobalUpdate: true}).Unscoped().Delete(m).Error; err != nil {
			panic(err)
		}
	}
}

type ewaCredM struct {
	id       string
	owner    int
	pub      string
	counter  uint32
	disabled bool
}

type ewaUserM struct {
	id     uint
	name   string
	email  string
	active bool
	state  string
}

type ewaChalM struct {
	tok     string
	user    int
	expires time.Time
	used    bool
}

type ewaTokM struct {
	tok       string
	kind      string
	user      int // -1: passwordless
	challenge string
	expires   time.Time
	used      bool
}

type ewaWorld struct {
	db    *gorm.DB
	c     *KeyorixCore
	rp    *ewaRP
	now   time.Time
	users [2]*ewaUserM
	creds []*ewaCredM // [0],[1] owned by user 0; [2] by user 1
	chals []*ewaChalM
	toks  []*ewaTokM
	sessN map[uint]int // model: sessions per user
}

var ewaStates = []string{AccountActive, AccountSuspended, AccountDeprovisioned, AccountPendingFirstLogin, ""}

func ewaBlocked(state string) bool {
	switch strings.TrimSpace(state) {
	case AccountActive, AccountPendingFirstLogin, AccountPasswordResetRequired:
		return false
	}
	return true // suspended, deprovisioned, blank and unknown fail closed
}

func ewaNewWorld(startCounter [3]uint32) *ewaWorld {
	// The storage layer localises its user errors (local_users.go); without this
	// the target only passes when an earlier test of the package initialised i18n.
	if err := i18n.InitializeForTesting(); err != nil {
		panic(err)
	}
	db := ewaDatabase()
	ewaReset(db)
	n := ewaExec.Add(1)
	base := uint(n)*10 + 1000
	w := &ewaWorld{db: db, rp: &ewaRP{}, sessN: map[uint]int{},
		now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(n) * 72 * time.Hour)}
	for i := range w.users {
		id := base + uint(i)
		u := &ewaUserM{id: id, name: fmt.Sprintf("ewauser%d", id), email: fmt.Sprintf("ewa%d@example.test", id),
			active: true, state: AccountActive}
		w.users[i] = u
		if err := db.Create(&models.User{ID: id, Username: u.name, UsernameFolded: u.name, Email: u.email,
			EmailFolded: u.email, AccountState: AccountActive, IsActive: true}).Error; err != nil {
			panic(err)
		}
	}
	owners := [3]int{0, 0, 1}
	for i := range startCounter {
		cm := &ewaCredM{id: fmt.Sprintf("ewacred-%d-%d", base, i), owner: owners[i], pub: fmt.Sprintf("key-%d-%d", base, i), counter: startCounter[i]}
		w.creds = append(w.creds, cm)
		var sc ewaCred
		sc.ID, sc.PubKey = []byte(cm.id), cm.pub
		sc.Authenticator.SignCount = cm.counter
		blob, _ := json.Marshal(sc)
		if err := db.Create(&models.WebAuthnCredential{UserID: w.users[cm.owner].id, CredentialID: []byte(cm.id),
			Name: "k", CredentialBlob: blob}).Error; err != nil {
			panic(err)
		}
	}
	w.c = &KeyorixCore{storage: store.NewLocalStorage(db), now: func() time.Time { return w.now }, passwordPolicy: DefaultPasswordPolicy()}
	w.c.SetWebAuthn(w.rp)
	return w
}

// ---- observations -------------------------------------------------------

func (w *ewaWorld) sessionCount(uid uint) int {
	var n int64
	if err := w.db.Model(&models.Session{}).Where("user_id = ?", uid).Count(&n).Error; err != nil {
		panic(err)
	}
	return int(n)
}

func (w *ewaWorld) chalUsed(tok string) bool {
	var ch models.MFAChallenge
	if err := w.db.Where("token_hash = ?", sha256Hex(tok)).First(&ch).Error; err != nil {
		panic(err)
	}
	return ch.UsedAt != nil
}

func (w *ewaWorld) tokUsed(tok string) bool {
	var s models.WebAuthnSession
	if err := w.db.Where("token_hash = ?", sha256Hex(tok)).First(&s).Error; err != nil {
		panic(err)
	}
	return s.UsedAt != nil
}

func (w *ewaWorld) credRow(id string) (counter uint32, disabled bool) {
	var row models.WebAuthnCredential
	if err := w.db.Where("credential_id = ?", []byte(id)).First(&row).Error; err != nil {
		panic(err)
	}
	var sc ewaCred
	if err := json.Unmarshal(row.CredentialBlob, &sc); err != nil {
		panic(err)
	}
	return sc.Authenticator.SignCount, row.Disabled
}

// ---- program ------------------------------------------------------------

// ewaFin is one decoded finish operation.
type ewaFin struct {
	passwordless bool
	chalSel      uint8
	tokSel       uint8
	cred         uint8 // 0..2 world credentials, else unknown
	ctrSel       uint8
	flags        uint8
	handleSel    uint8
}

const (
	ewaFSig  = 1 << iota // signature verifies
	ewaFKey              // signed with the stored key
	ewaFUV               // user verification flag
	ewaFUP               // user presence flag
	ewaFBind             // assertion challenge is the consumed ceremony's challenge
)

func (w *ewaWorld) pickChal(sel uint8) (*ewaChalM, string) {
	i := int(sel) % (len(w.chals) + 1)
	if i == len(w.chals) {
		return nil, "ewa-garbage-challenge"
	}
	return w.chals[i], w.chals[i].tok
}

func (w *ewaWorld) pickTok(sel uint8) (*ewaTokM, string) {
	i := int(sel) % (len(w.toks) + 1)
	if i == len(w.toks) {
		return nil, "ewa-garbage-token"
	}
	return w.toks[i], w.toks[i].tok
}

// assertion builds what the authenticator sent. consumed is the model's ceremony
// row the finish will consume (nil if none), used for the "challenge-bound" flag.
func (w *ewaWorld) assertion(f ewaFin, tokM *ewaTokM) (*ewaAssertion, *ewaCredM) {
	a := &ewaAssertion{SigValid: f.flags&ewaFSig != 0, UV: f.flags&ewaFUV != 0, UP: f.flags&ewaFUP != 0}
	var cm *ewaCredM
	if int(f.cred)%4 < len(w.creds) {
		cm = w.creds[int(f.cred)%4]
		a.CredID, a.PubKey = []byte(cm.id), cm.pub
	} else {
		a.CredID, a.PubKey = []byte("ewa-unknown-cred"), "key-unknown"
	}
	if f.flags&ewaFKey == 0 {
		a.PubKey += "-other"
	}
	if f.flags&ewaFBind != 0 && tokM != nil {
		a.Challenge = tokM.challenge
	} else if len(w.toks) > 0 {
		a.Challenge = w.toks[int(f.tokSel)%len(w.toks)].challenge + "-x" // another ceremony's / forged
	} else {
		a.Challenge = "ewa-no-challenge"
	}
	stored := uint32(0)
	if cm != nil {
		stored = cm.counter
	}
	switch f.ctrSel % 8 {
	case 0, 7:
		a.Counter = stored + 1
	case 1:
		a.Counter = stored
	case 2:
		a.Counter = stored - 1 // wraps to MaxUint32 when stored is 0: harmless, a large forward jump
	case 3:
		a.Counter = 0
	case 4:
		a.Counter = stored + 1000
	case 5:
		a.Counter = math.MaxUint32
	case 6:
		a.Counter = 1
	}
	// user handle (passwordless): 0 U0, 1 U1, 2 nonexistent id, 3 short, 4 zero, 5 above MaxInt64
	h := make([]byte, 8)
	switch f.handleSel % 6 {
	case 0:
		binary.BigEndian.PutUint64(h, uint64(w.users[0].id))
	case 1:
		binary.BigEndian.PutUint64(h, uint64(w.users[1].id))
	case 2:
		binary.BigEndian.PutUint64(h, uint64(w.users[1].id)+500)
	case 3:
		h = h[:7]
	case 4:
		// zero handle
	case 5:
		binary.BigEndian.PutUint64(h, math.MaxInt64+1)
	}
	a.Handle = h
	return a, cm
}

func (w *ewaWorld) runFinish(f ewaFin) (violation string) {
	var chM *ewaChalM
	var chTok string
	var tokM *ewaTokM
	var tok string
	if !f.passwordless {
		chM, chTok = w.pickChal(f.chalSel)
	}
	tokM, tok = w.pickTok(f.tokSel)
	a, cm := w.assertion(f, tokM)

	before := [2]int{w.sessionCount(w.users[0].id), w.sessionCount(w.users[1].id)}
	var err error
	var sessionRet bool
	if f.passwordless {
		s, _, _, lc, e := w.c.FinishWebAuthnPasswordlessLoginPending(context.Background(), tok, "ua", "203.0.113.5", a)
		err, sessionRet = e, s != nil
		if e == nil && lc != nil {
			lc.Succeeded(context.Background())
		}
	} else {
		s, _, _, lc, e := w.c.FinishWebAuthnLoginPending(context.Background(), chTok, tok, "ua", "203.0.113.5", a)
		err, sessionRet = e, s != nil
		if e == nil && lc != nil {
			lc.Succeeded(context.Background())
		}
	}
	after := [2]int{w.sessionCount(w.users[0].id), w.sessionCount(w.users[1].id)}

	// ---- model transition ----
	expectUser := -1 // user index a session must be minted for, -1 none
	cloneExpected := false
	var advanceTo *uint32
	if f.passwordless {
		if tokM != nil && !tokM.used && w.now.Before(tokM.expires) {
			tokM.used = true
			if tokM.kind == "passwordless" {
				// handle -> resolved user
				ru := -1
				switch f.handleSel % 6 {
				case 0:
					ru = 0
				case 1:
					ru = 1
				}
				if ru >= 0 && cm != nil && cm.owner == ru && !cm.disabled && string(a.CredID) == cm.id &&
					a.SigValid && a.PubKey == cm.pub && a.UV && a.UP && a.Challenge == tokM.challenge {
					clone := a.Counter <= cm.counter && (a.Counter != 0 || cm.counter != 0)
					if clone {
						cloneExpected = true
					} else if !ewaBlocked(w.users[ru].state) && w.users[ru].active {
						expectUser = ru
						c := a.Counter
						advanceTo = &c
					}
					// otherwise verified but the account gate refuses: counter is NOT
					// advanced (gate runs before persistUpdatedCredential on this path).
				}
			}
		}
	} else {
		if chM != nil && !chM.used && w.now.Before(chM.expires) {
			chM.used = true
			if tokM != nil && !tokM.used && w.now.Before(tokM.expires) {
				tokM.used = true
				u := chM.user
				if tokM.kind == "login" && tokM.user == u && w.users[u].active && !ewaBlocked(w.users[u].state) {
					if cm != nil && cm.owner == u && !cm.disabled && string(a.CredID) == cm.id &&
						a.SigValid && a.PubKey == cm.pub && a.UV && a.UP && a.Challenge == tokM.challenge {
						if a.Counter <= cm.counter && (a.Counter != 0 || cm.counter != 0) {
							cloneExpected = true
						} else {
							expectUser = u
							c := a.Counter
							advanceTo = &c
						}
					}
				}
			}
		}
	}
	if cloneExpected {
		cm.disabled = true
	}
	if advanceTo != nil {
		cm.counter = *advanceTo
	}
	if expectUser >= 0 {
		w.sessN[w.users[expectUser].id]++
	}

	// ---- judgement ----
	for i := range before {
		d := after[i] - before[i]
		want := 0
		if expectUser == i {
			want = 1
		}
		if d != want {
			return fmt.Sprintf("user %d: %d new session(s), model expects %d (error: %v)", i, d, want, err)
		}
	}
	if expectUser >= 0 && (err != nil || !sessionRet) {
		return fmt.Sprintf("a finish meeting every condition was refused: %v", err)
	}
	if expectUser < 0 && (err == nil || sessionRet) {
		return "a finish the model refuses reported success"
	}
	for i, c := range w.chals {
		if got := w.chalUsed(c.tok); got != c.used {
			return fmt.Sprintf("challenge %d used=%v in the store, model says %v (single-use / consume order)", i, got, c.used)
		}
	}
	for i, t := range w.toks {
		if got := w.tokUsed(t.tok); got != t.used {
			return fmt.Sprintf("ceremony row %d (%s) used=%v in the store, model says %v", i, t.kind, got, t.used)
		}
	}
	for i, c := range w.creds {
		ctr, dis := w.credRow(c.id)
		if ctr != c.counter || dis != c.disabled {
			return fmt.Sprintf("credential %d: stored counter=%d disabled=%v, model counter=%d disabled=%v", i, ctr, dis, c.counter, c.disabled)
		}
	}
	if f.passwordless && err != nil {
		for _, u := range w.users {
			if strings.Contains(err.Error(), u.name) || strings.Contains(err.Error(), u.email) {
				return "refused passwordless finish names the account in its error text"
			}
		}
	}
	return ""
}

// ewaOps decodes a program: 5 bytes per op.
func (w *ewaWorld) run(prog []byte) string {
	ctx := context.Background()
	for i := 0; i+5 <= len(prog) && i < 5*24; i += 5 {
		op, a, b, c, d := prog[i], prog[i+1], prog[i+2], prog[i+3], prog[i+4]
		switch op % 7 {
		case 0: // issue a password-step challenge for user a%2
			u := int(a) % 2
			tok, err := w.c.CreateMFAChallenge(ctx, w.users[u].id)
			if err != nil {
				return "CreateMFAChallenge: " + err.Error()
			}
			w.chals = append(w.chals, &ewaChalM{tok: tok, user: u, expires: w.now.Add(mfaChallengeTTL)})
		case 1: // begin login on a challenge
			chM, tok := w.pickChal(a)
			_, token, err := w.c.BeginWebAuthnLogin(ctx, tok)
			live := chM != nil && !chM.used && w.now.Before(chM.expires)
			if err == nil && !live {
				return "BeginWebAuthnLogin issued a ceremony for a challenge that is consumed, expired or never issued"
			}
			if err == nil {
				w.toks = append(w.toks, &ewaTokM{tok: token, kind: "login", user: chM.user, challenge: w.rp.lastChall,
					expires: w.now.Add(webauthnSessionTTL)})
			}
		case 2:
			_, token, err := w.c.BeginWebAuthnPasswordlessLogin(ctx)
			if err != nil {
				return "BeginWebAuthnPasswordlessLogin: " + err.Error()
			}
			w.toks = append(w.toks, &ewaTokM{tok: token, kind: "passwordless", user: -1, challenge: w.rp.lastChall,
				expires: w.now.Add(webauthnSessionTTL)})
		case 3, 4:
			f := ewaFin{passwordless: op%7 == 4, chalSel: a, tokSel: b, cred: c, ctrSel: c >> 2, flags: d, handleSel: a >> 4}
			if msg := w.runFinish(f); msg != "" {
				return fmt.Sprintf("op %d (%+v): %s", i/5, f, msg)
			}
		case 5: // advance the clock
			unit := [4]time.Duration{time.Second, 10 * time.Second, time.Minute, 10 * time.Minute}[b%4]
			w.now = w.now.Add(time.Duration(a) * unit)
		case 6: // change account state of user a%2
			u := w.users[int(a)%2]
			switch b % 7 {
			case 0, 1, 2, 3, 4:
				u.state, u.active = ewaStates[int(b)%5], true
			case 5:
				u.state, u.active = AccountActive, false
			case 6:
				u.state, u.active = AccountActive, true
			}
			if err := w.db.Model(&models.User{}).Where("id = ?", u.id).
				Updates(map[string]any{"account_state": u.state, "is_active": u.active}).Error; err != nil {
				panic(err)
			}
		}
	}
	return ""
}

func FuzzWebAuthnLoginFinish(f *testing.F) {
	// op, a, b, c, d. flags: Sig|Key|UV|UP|Bind = 31.
	const all = ewaFSig | ewaFKey | ewaFUV | ewaFUP | ewaFBind
	prog := func(ops ...[5]byte) []byte {
		var out []byte
		for _, o := range ops {
			out = append(out, o[:]...)
		}
		return out
	}
	add := func(p []byte) { f.Add(p, uint8(0), uint8(0), uint8(0)) }
	addC := func(p []byte, c0 uint8) { f.Add(p, c0, uint8(0), uint8(0)) }
	chal := [5]byte{0, 0, 0, 0, 0}
	chal1 := [5]byte{0, 1, 0, 0, 0} // challenge for the other user
	begin := [5]byte{1, 0, 0, 0, 0}
	pbegin := [5]byte{2, 0, 0, 0, 0}
	fin := func(chalSel, tokSel, cred, ctr, flags byte) [5]byte {
		return [5]byte{3, chalSel, tokSel, cred | ctr<<2, flags}
	}
	pfin := func(tokSel, cred, ctr, flags, handle byte) [5]byte {
		return [5]byte{4, handle << 4, tokSel, cred | ctr<<2, flags}
	}
	add(prog(chal, begin, fin(0, 0, 0, 0, all)))                                                         // valid second-factor login
	add(prog(chal, begin, fin(0, 0, 0, 0, all), fin(0, 0, 0, 0, all)))                                   // replay
	addC(prog(chal, begin, fin(0, 0, 0, 1, all)), 2)                                                     // counter equal to stored 2: clone
	addC(prog(chal, begin, fin(0, 0, 0, 2, all)), 2)                                                     // counter below stored: clone
	addC(prog(chal, begin, fin(0, 0, 0, 0, all), chal, [5]byte{1, 1, 0, 0, 0}, fin(1, 1, 0, 1, all)), 0) // second login repeats the counter
	addC(prog(pbegin, pfin(0, 0, 1, all, 0)), 3)                                                         // passwordless clone
	add(prog(chal, chal1, [5]byte{1, 1, 0, 0, 0}, fin(0, 0, 0, 0, all)))                                 // challenge of U0, ceremony of U1
	add(prog(chal, begin, pfin(0, 0, 0, all, 0)))                                                        // login ceremony row on the passwordless finish
	add(prog(pbegin, [5]byte{5, 6, 2, 0, 0}, pfin(0, 0, 0, all, 0)))                                     // passwordless ceremony row expired (6 min)
	add(prog(pbegin, [5]byte{6, 0, 1, 0, 0}, pfin(0, 0, 0, all, 0)))                                     // passwordless, account suspended before the finish
	add(prog(chal, begin, [5]byte{6, 0, 5, 0, 0}, fin(0, 0, 0, 0, all)))                                 // login, account deactivated (is_active=false) after begin
	add(prog(pbegin, [5]byte{6, 0, 5, 0, 0}, pfin(0, 0, 0, all, 0)))                                     // passwordless, account deactivated before the finish
	addC(prog(chal, begin, fin(0, 0, 0, 1, all), chal, [5]byte{1, 1, 0, 0, 0}, fin(1, 1, 0, 0, all)), 2) // clone-disabled credential used again
	add(prog(chal, begin, fin(0, 0, 2, 0, all)))                                                         // credential of the other user
	add(prog(chal, begin, fin(0, 0, 0, 0, all&^ewaFSig)))                                                // bad signature
	add(prog(chal, begin, fin(0, 0, 0, 0, all&^ewaFBind)))                                               // other ceremony's challenge
	add(prog(chal, pbegin, fin(0, 0, 0, 0, all)))                                                        // passwordless row on login finish
	add(prog(chal, begin, [5]byte{5, 40, 3, 0, 0}, fin(0, 0, 0, 0, all)))                                // 400 minutes later: expired
	add(prog(chal, begin, [5]byte{6, 0, 1, 0, 0}, fin(0, 0, 0, 0, all)))                                 // suspended after begin
	add(prog(pbegin, pfin(0, 0, 0, all, 0)))                                                             // valid passwordless login
	add(prog(pbegin, pfin(0, 0, 0, all, 0), pfin(0, 0, 0, all, 0)))                                      // passwordless replay
	add(prog(pbegin, pfin(0, 0, 0, all, 1)))                                                             // handle of the other user
	add(prog(pbegin, pfin(0, 0, 0, all, 2), pbegin, pfin(1, 0, 0, all, 0)))                              // nonexistent handle, then valid
	add(prog(chal, begin, fin(0, 0, 0, 3, all), pbegin, pfin(1, 0, 3, all, 0)))                          // counter 0 then 0 (platform authenticator)

	f.Fuzz(func(t *testing.T, prog []byte, c0, c1, c2 uint8) {
		var w *ewaWorld
		fuzzutil.Guard(t.Fatalf, "FinishWebAuthnLogin", func() {
			w = ewaNewWorld([3]uint32{uint32(c0 % 4), uint32(c1 % 4), uint32(c2 % 4)})
			if msg := w.run(prog); msg != "" {
				t.Fatalf("%s", msg)
			}
		})
	})
}

// TestEWALiveness: the pristine programs really log in. Without this the model
// equivalence could pass on a world in which nothing ever mints (a vacuous green).
func TestEWALiveness(t *testing.T) {
	const all = ewaFSig | ewaFKey | ewaFUV | ewaFUP | ewaFBind
	login := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 0, all}
	w := ewaNewWorld([3]uint32{0, 0, 0})
	if msg := w.run(login); msg != "" {
		t.Fatal(msg)
	}
	if got := w.sessionCount(w.users[0].id); got != 1 || w.sessN[w.users[0].id] != 1 {
		t.Fatalf("second-factor login did not mint exactly one session for U0: store=%d model=%d", got, w.sessN[w.users[0].id])
	}
	if ctr, _ := w.credRow(w.creds[0].id); ctr != 1 {
		t.Fatalf("counter not advanced after a successful login: %d", ctr)
	}
	pw := []byte{2, 0, 0, 0, 0, 4, 0, 0, 0, all}
	w = ewaNewWorld([3]uint32{0, 0, 0})
	if msg := w.run(pw); msg != "" {
		t.Fatal(msg)
	}
	if got := w.sessionCount(w.users[0].id); got != 1 {
		t.Fatalf("passwordless login did not mint exactly one session for U0: %d", got)
	}
	if w.rp.validated != 1 {
		t.Fatalf("stub verifier called %d times, want 1", w.rp.validated)
	}
}
