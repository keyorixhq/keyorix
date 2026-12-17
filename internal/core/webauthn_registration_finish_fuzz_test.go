package core

// EWR1 target: KeyorixCore.BeginWebAuthnRegistration / FinishWebAuthnRegistration,
// the step that adds a passkey (a new authentication factor) to an account:
// the session owner, the password / step-up re-authentication, the single-use
// ceremony row, and the credential write.
//
// Inventory. The HTTP handler (server/http/handlers/webauthn.go) takes the user
// id from the authenticated session and passes the body's ceremony token, name,
// proof and the parsed attestation to core. The attestation parser and signature
// check (go-webauthn) are replaced by a stub relying party (wrRP) that accepts an
// attestation iff the harness says so AND its challenge equals the stored ceremony
// row's challenge AND the row's user handle is the finishing user's (the two
// bindings the real library enforces); everything this target finds is in
// keyorix's own code. Real SQLite storage is used (not MockStorage) so the
// credential-id unique index, the single-use consume and the transaction are the
// production ones. The fuzzer drives a sequence of ops over two users A (1) and
// B (2): begin as either, finish as either with a token chosen from {own latest,
// other user's latest, oldest, garbage, empty, a login-purpose row}, a password
// chosen from {right, wrong, empty, the other user's}, an attestation chosen from
// {accepted, rejected, challenge of another ceremony}, a credential id from a
// small pool that includes ids B (and A) already store, clock advances around the
// 5 minute ceremony TTL, and out-of-band step-up grants (re-auth purpose or the
// ambient login purpose).
//
// Oracle (a model written from the doc comments, not a copy of the code). After
// EVERY op the database must equal the model:
//   - credentials: each user's stored ids (blob bytes included) are exactly the
//     model's. A finish stores at most one row, for the user holding the session,
//     only when (re-auth passed) AND (the ceremony row exists, is unexpired,
//     unused, was issued by Begin for THIS user with purpose "register") AND
//     (the attestation was accepted for THAT ceremony's challenge) AND (the
//     credential id is stored for nobody, disabled rows included). A replay never
//     stores a second row; one id is never stored twice or for two users; another
//     user's rows, flag and grants are untouched.
//   - re-auth: password right, and when the user already has a second factor
//     (WebAuthnEnabled) an unconsumed re-auth-purpose grant (an ambient login
//     grant does not count); every live grant of the purpose is consumed on success only; the first
//     registration purges the user's grants.
//   - consumption: a ceremony row is marked used iff a finish got past re-auth
//     with a valid row (documented order: re-auth first, then consume; a wrong
//     password or a missing grant leaves the row usable). A row consumed for the
//     wrong user/purpose or a rejected attestation stays consumed.
//   - flags: WebAuthnEnabled per user equals the model; one webauthn.registered
//     audit row per success, for the registering user only.
//   - response: the returned row carries the finishing user and the new id; the
//     begin options' excludeCredentials list is exactly the caller's own
//     non-disabled ids (never another user's); no error text contains another
//     user's credential id (raw, base64url or hex).
//
// Not covered: the real attestation parser and signature verification (go-webauthn
// and the spec-vector tests), the HTTP layer's session authentication and rate
// limiting, TOTP as the re-auth proof (the users have no TOTP), account lockout
// (policy off), concurrency between replicas (the cap's count-then-insert is
// serialised by LockUserForUpdate in the insert transaction; not exercised here),
// Postgres, an empty credential id (the parser refuses it before core).
//
// Cap and name (#5670, model literals wrModelCap / wrModelNameMax): a user stores at
// most 20 passkeys (disabled rows count); Begin and Finish refuse at the cap, Finish
// before re-auth and before the ceremony row is spent; a name is trimmed and at most
// 64 runes, refused (never truncated) above that, with the same early refusal.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// ---- stub relying party ----

type wrStubCred struct {
	ID []byte `json:"id"`
}

type wrStubSess struct {
	Challenge string `json:"challenge"`
	UserID    []byte `json:"user_id"`
}

type wrAttest struct {
	accept    bool
	challenge string
	credID    []byte
}

type wrRP struct {
	seq        int
	leakAll    bool // mutant: ignore the challenge binding
	finishes   int
	lastBegin  ports.WebAuthnUser
	lastIssued string // challenge of the last Begin
}

var _ ports.WebAuthnRelyingParty = (*wrRP)(nil)

func (r *wrRP) DecodeCredential(blob []byte) (ports.WebAuthnCredential, error) {
	var c wrStubCred
	if err := json.Unmarshal(blob, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *wrRP) DecodeSession(data []byte) (ports.WebAuthnSession, error) {
	var s wrStubSess
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (r *wrRP) BeginRegistration(u ports.WebAuthnUser) (json.RawMessage, ports.WebAuthnSession, error) {
	r.seq++
	r.lastBegin = u
	ch := fmt.Sprintf("kx-ewr1-ch-%d", r.seq)
	r.lastIssued = ch
	excl := []string{}
	for _, c := range u.Credentials {
		excl = append(excl, base64.RawURLEncoding.EncodeToString(c.(*wrStubCred).ID))
	}
	opts, _ := json.Marshal(map[string]any{"challenge": ch, "excludeCredentials": excl})
	return opts, &wrStubSess{Challenge: ch, UserID: u.ID}, nil
}

func (r *wrRP) FinishRegistration(u ports.WebAuthnUser, session ports.WebAuthnSession, parsed ports.WebAuthnParsed) (ports.WebAuthnVerified, error) {
	r.finishes++
	s, ok := session.(*wrStubSess)
	a, ok2 := parsed.(*wrAttest)
	if !ok || !ok2 {
		return ports.WebAuthnVerified{}, errors.New("stub: wrong types")
	}
	if !a.accept || (!r.leakAll && a.challenge != s.Challenge) || !bytes.Equal(s.UserID, u.ID) {
		return ports.WebAuthnVerified{}, errors.New("stub: attestation refused")
	}
	return ports.WebAuthnVerified{ID: a.credID, Credential: &wrStubCred{ID: a.credID}}, nil
}

func (r *wrRP) BeginLogin(ports.WebAuthnUser) (json.RawMessage, ports.WebAuthnSession, error) {
	return nil, nil, errors.New("stub: unused")
}

func (r *wrRP) ValidateLogin(ports.WebAuthnUser, ports.WebAuthnSession, ports.WebAuthnParsed) (ports.WebAuthnVerified, error) {
	return ports.WebAuthnVerified{}, errors.New("stub: unused")
}

func (r *wrRP) BeginPasskeyLogin() (json.RawMessage, ports.WebAuthnSession, error) {
	return nil, nil, errors.New("stub: unused")
}

func (r *wrRP) ValidatePasskeyLogin(func(rawID, userHandle []byte) (ports.WebAuthnUser, error), ports.WebAuthnSession, ports.WebAuthnParsed) (ports.WebAuthnVerified, error) {
	return ports.WebAuthnVerified{}, errors.New("stub: unused")
}

// ---- ops ----

type wrOp struct {
	kind byte // 0 begin, 1 finish, 2 grant, 3 advance clock
	a, b byte
	c, d byte
	e    byte
}

const (
	wrOpBegin = iota
	wrOpFinish
	wrOpGrant
	wrOpAdvance
)

const wrMaxOps = 18

func wrDecode(data []byte) (setup byte, ops []wrOp) {
	if len(data) == 0 {
		return 0, nil
	}
	setup, data = data[0], data[1:]
	for len(data) >= 6 && len(ops) < wrMaxOps {
		ops = append(ops, wrOp{kind: data[0] % 4, a: data[1], b: data[2], c: data[3], d: data[4], e: data[5]})
		data = data[6:]
	}
	return setup, ops
}

func wrEncode(setup byte, ops []wrOp) []byte {
	out := []byte{setup}
	for _, o := range ops {
		out = append(out, o.kind, o.a, o.b, o.c, o.d, o.e)
	}
	return out
}

// ---- mutants (storage wrappers or relying-party tweaks) ----

type wrMutant int

const (
	wrNoMutant         wrMutant = iota
	wrMutReplay                 // the ceremony row is not single-use
	wrMutNoExpiry               // the ceremony row's expiry is ignored
	wrMutWrongOwner             // the credential is written for the other user
	wrMutSwallowDup             // a failed credential write is reported as success
	wrMutNoStepUp               // the enrolled second factor is invisible to the re-auth check
	wrMutAnySession             // the ceremony row is accepted for any user and purpose
	wrMutListAll                // the user's credential list is every user's
	wrMutClobberOthers          // the write also deletes the other user's credentials
	wrMutRPNoChallenge          // the (stub) relying party ignores the challenge binding
	wrMutEnableAll              // the write also flips the flag on for the other user
)

// ---- the world ----

type wrTok struct {
	user      uint
	purpose   string
	challenge string
	expires   time.Time
	used      bool
}

type wrWorld struct {
	c   *KeyorixCore
	db  *gorm.DB
	rp  *wrRP
	now time.Time
	mut wrMutant

	actor uint // the user of the op in flight (for mutants)

	pw       map[uint]string
	tokens   map[string]*wrTok
	order    []string // tokens in issue order
	grants   map[uint]int
	enrolled map[uint]bool
	creds    map[uint]map[string]bool // hex id -> present
	disabled map[string]bool
	audits   map[uint]int
	fresh    int
	viol     []string
}

var (
	wrHashOnce sync.Once
	wrHashes   = map[uint]string{}
)

func wrPW(u uint) string { return fmt.Sprintf("Kx-ewr1-pass-%d-Zq9!", u) }

func wrHash(u uint) string {
	wrHashOnce.Do(func() {
		for _, id := range []uint{1, 2} {
			h, _ := bcrypt.GenerateFromPassword([]byte(wrPW(id)), bcrypt.MinCost)
			wrHashes[id] = string(h)
		}
	})
	return wrHashes[u]
}

// The model's own copy of the rules (written from the issue text, not read from
// core): at most wrModelCap stored passkeys per user (disabled rows count), a
// trimmed name of at most wrModelNameMax runes, refused (never truncated).
const (
	wrModelCap     = 20
	wrModelNameMax = 64
)

// wrName picks the label a finish submits: selector sel is o.a>>1.
func wrName(sel byte, u uint) string {
	switch sel % 8 {
	case 1:
		return strings.Repeat("é", wrModelNameMax)
	case 2:
		return strings.Repeat("é", wrModelNameMax+1)
	case 3:
		return "  " + strings.Repeat("x", wrModelNameMax) + "  "
	case 4:
		return strings.Repeat("x", wrModelNameMax+1)
	case 5:
		return " \t "
	case 6:
		return "\t pad \n"
	case 7:
		return " " + strings.Repeat("世", wrModelNameMax) + " "
	}
	return fmt.Sprintf("k%d", u)
}

func wrPool(i int) []byte { return []byte(fmt.Sprintf("kx-ewr1-pool-id-%d", i)) }

func (w *wrWorld) bad(format string, args ...any) {
	w.viol = append(w.viol, fmt.Sprintf(format, args...))
}

func newWRWorld(t testing.TB, setup byte, mut wrMutant) *wrWorld {
	db := sqlitetest.OpenWithDialector(t, "wrfinish_", sqlitedialect.Open, &gorm.Config{})
	require.NoError(t, db.AutoMigrate(&models.User{}, &models.Session{}, &models.AuditEvent{},
		&models.MFAChallenge{}, &models.WebAuthnCredential{}, &models.WebAuthnSession{}, &models.Notification{},
		&models.MFAStepupToken{}, &models.MFAStepUpGrant{}))
	w := &wrWorld{db: db, rp: &wrRP{leakAll: mut == wrMutRPNoChallenge}, mut: mut,
		now:    time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC),
		pw:     map[uint]string{1: wrPW(1), 2: wrPW(2)},
		tokens: map[string]*wrTok{}, grants: map[uint]int{}, enrolled: map[uint]bool{},
		creds: map[uint]map[string]bool{1: {}, 2: {}}, disabled: map[string]bool{}, audits: map[uint]int{}}
	for _, id := range []uint{1, 2} {
		require.NoError(t, db.Create(&models.User{ID: id, Username: fmt.Sprintf("u%d", id), UsernameFolded: fmt.Sprintf("u%d", id),
			Email: fmt.Sprintf("u%d@x.io", id), EmailFolded: fmt.Sprintf("u%d@x.io", id),
			PasswordHash: wrHash(id), IsActive: true, AccountState: "active"}).Error)
	}
	var st storage.Storage = store.NewLocalStorage(db)
	if mut != wrNoMutant && mut != wrMutRPNoChallenge {
		st = hooked(st, w.hooks())
	}
	w.c = &KeyorixCore{storage: st, now: func() time.Time { return w.now }, passwordPolicy: DefaultPasswordPolicy()}
	w.c.SetWebAuthn(w.rp)

	seed := func(u uint, id []byte, disabled bool) {
		blob, _ := json.Marshal(wrStubCred{ID: id})
		require.NoError(t, db.Create(&models.WebAuthnCredential{UserID: u, CredentialID: id, Name: "seed", CredentialBlob: blob, Disabled: disabled}).Error)
		w.creds[u][hex.EncodeToString(id)] = true
		if disabled {
			w.disabled[hex.EncodeToString(id)] = true
		}
		if !disabled && !w.enrolled[u] {
			w.enrolled[u] = true
			require.NoError(t, db.Model(&models.User{}).Where("id = ?", u).Update("web_authn_enabled", true).Error)
		}
	}
	if setup&1 != 0 {
		seed(2, wrPool(0), false)
	}
	if setup&2 != 0 {
		seed(2, wrPool(1), true)
	}
	if setup&4 != 0 {
		seed(1, wrPool(2), false)
	}
	// 8: user 1 holds one slot below the cap; 16: user 1 holds exactly the cap (the
	// model's own literals, wrModelCap, not the production constant).
	fill := 0
	if setup&8 != 0 {
		fill = wrModelCap - 1
	}
	if setup&16 != 0 {
		fill = wrModelCap
	}
	for i := 0; i < fill; i++ {
		seed(1, []byte(fmt.Sprintf("kx-ewr1-capfill-%d", i)), false)
	}
	return w
}

func (w *wrWorld) hooks() *storeHooks {
	h := &storeHooks{WrapTx: true}
	switch w.mut {
	case wrMutReplay:
		h.ConsumeWebAuthnSession = func(next storage.Storage, ctx context.Context, hash string, now time.Time) (*models.WebAuthnSession, error) {
			s, err := next.ConsumeWebAuthnSession(ctx, hash, now)
			w.db.Model(&models.WebAuthnSession{}).Where("token_hash = ?", hash).Update("used_at", nil)
			return s, err
		}
	case wrMutNoExpiry:
		h.ConsumeWebAuthnSession = func(next storage.Storage, ctx context.Context, hash string, now time.Time) (*models.WebAuthnSession, error) {
			var row models.WebAuthnSession
			if w.db.Where("token_hash = ?", hash).First(&row).Error == nil {
				row.ExpiresAt = now.Add(time.Hour).UTC()
				w.db.Save(&row) // Save so the BeforeSave hook runs
			}
			return next.ConsumeWebAuthnSession(ctx, hash, now)
		}
	case wrMutAnySession:
		h.ConsumeWebAuthnSession = func(next storage.Storage, ctx context.Context, hash string, now time.Time) (*models.WebAuthnSession, error) {
			s, err := next.ConsumeWebAuthnSession(ctx, hash, now)
			if err == nil {
				s.UserID, s.Purpose = w.actor, "register"
			}
			return s, err
		}
	case wrMutWrongOwner:
		h.CreateWebAuthnCredential = func(next storage.Storage, ctx context.Context, c *models.WebAuthnCredential) error {
			c.UserID = 3 - c.UserID
			return next.CreateWebAuthnCredential(ctx, c)
		}
	case wrMutSwallowDup:
		h.CreateWebAuthnCredential = func(next storage.Storage, ctx context.Context, c *models.WebAuthnCredential) error {
			_ = next.CreateWebAuthnCredential(ctx, c)
			return nil
		}
	case wrMutClobberOthers:
		h.CreateWebAuthnCredential = func(next storage.Storage, ctx context.Context, c *models.WebAuthnCredential) error {
			rows, _ := next.ListWebAuthnCredentials(ctx, 3-c.UserID)
			for _, r := range rows {
				_ = next.DeleteWebAuthnCredential(ctx, r.UserID, r.ID)
			}
			return next.CreateWebAuthnCredential(ctx, c)
		}
	case wrMutEnableAll:
		h.SetUserWebAuthnEnabled = func(next storage.Storage, ctx context.Context, id uint, on bool) error {
			if err := next.SetUserWebAuthnEnabled(ctx, 3-id, on); err != nil {
				return err
			}
			return next.SetUserWebAuthnEnabled(ctx, id, on)
		}
	case wrMutNoStepUp:
		// The account's second factor is invisible to the re-auth check: a password alone passes.
		h.GetUser = func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
			u, err := next.GetUser(ctx, id)
			if u != nil {
				u.WebAuthnEnabled, u.MFAEnabled = false, false
			}
			return u, err
		}
	case wrMutListAll:
		h.ListWebAuthnCredentials = func(next storage.Storage, ctx context.Context, _ uint) ([]*models.WebAuthnCredential, error) {
			var all []*models.WebAuthnCredential
			err := w.db.Find(&all).Error
			return all, err
		}
	}
	return h
}

// ---- running ----

func (w *wrWorld) otherThan(u uint) uint { return 3 - u }

func wrUser(b byte) uint { return uint(b%2) + 1 }

func (w *wrWorld) begin(o wrOp) {
	u := wrUser(o.a)
	w.actor = u
	ctx := context.Background()
	opts, tok, err := w.c.BeginWebAuthnRegistration(ctx, u)
	if len(w.creds[u]) >= wrModelCap {
		// At the cap Begin refuses before the ceremony: no options, no token.
		if err == nil {
			w.bad("begin for user %d succeeded with %d stored passkeys; the cap is %d", u, len(w.creds[u]), wrModelCap)
		} else {
			w.checkNoLeak(u, err.Error())
		}
		return
	}
	if err != nil {
		w.bad("begin for user %d failed: %v", u, err)
		return
	}
	// The options may list only the caller's own non-disabled ids.
	var parsed struct {
		Challenge          string   `json:"challenge"`
		ExcludeCredentials []string `json:"excludeCredentials"`
	}
	if err := json.Unmarshal(opts, &parsed); err != nil {
		w.bad("begin options undecodable: %v", err)
		return
	}
	want := map[string]bool{}
	for id := range w.creds[u] {
		if !w.disabled[id] {
			raw, _ := hex.DecodeString(id)
			want[base64.RawURLEncoding.EncodeToString(raw)] = true
		}
	}
	got := map[string]bool{}
	for _, e := range parsed.ExcludeCredentials {
		got[e] = true
	}
	if !wrSetEq(want, got) {
		w.bad("begin for user %d excludeCredentials = %v, want exactly the caller's own %v", u, wrKeys(got), wrKeys(want))
	}
	if !bytes.Equal(w.rp.lastBegin.ID, wrHandle(u)) {
		w.bad("begin for user %d ran the relying party for handle %x", u, w.rp.lastBegin.ID)
	}
	w.tokens[tok] = &wrTok{user: u, purpose: "register", challenge: parsed.Challenge, expires: w.now.Add(webauthnSessionTTL)}
	w.order = append(w.order, tok)
}

func wrHandle(u uint) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(u))
	return b
}

func (w *wrWorld) grant(o wrOp) {
	u := wrUser(o.a)
	purpose := models.MFAStepUpPurposeReauth
	if o.b%2 == 1 {
		purpose = models.MFAStepUpPurposeRestrictedSecretRead
	}
	// ExpiresAt is relative to the real clock only through authEffectiveNow, which
	// follows c.now: far in the future for every clock the harness reaches.
	require.NoError(wrT, w.db.Create(&models.MFAStepUpGrant{UserID: u, Purpose: purpose, ExpiresAt: w.now.Add(100 * time.Hour)}).Error)
	if purpose == models.MFAStepUpPurposeReauth {
		w.grants[u]++
	}
}

// wrT lets helpers fail a fuzz exec on a harness (not product) error.
var wrT testing.TB

func (w *wrWorld) advance(o wrOp) {
	d := []time.Duration{0, time.Second, 4*time.Minute + 59*time.Second, 5 * time.Minute, 5*time.Minute + time.Second, time.Hour}
	w.now = w.now.Add(d[int(o.a)%len(d)])
}

func (w *wrWorld) pickToken(u uint, sel byte) (string, *wrTok) {
	latest := func(of uint) (string, *wrTok) {
		for _, k := range slices.Backward(w.order) {
			if t := w.tokens[k]; t.user == of && t.purpose == "register" {
				return k, t
			}
		}
		return "kx-ewr1-garbage-token", nil
	}
	switch sel % 6 {
	case 0:
		return latest(u)
	case 1:
		return latest(w.otherThan(u))
	case 2:
		if len(w.order) > 0 {
			return w.order[0], w.tokens[w.order[0]]
		}
	case 3:
		return "kx-ewr1-garbage-token", nil
	case 4:
		// A row of another purpose (a login ceremony) for this very user.
		w.rp.seq++
		ch := fmt.Sprintf("kx-ewr1-login-%d", w.rp.seq)
		tok, err := w.c.storeWebAuthnSession(context.Background(), u, "login", &wrStubSess{Challenge: ch, UserID: wrHandle(u)})
		if err != nil {
			wrT.Fatalf("store login row: %v", err)
		}
		t := &wrTok{user: u, purpose: "login", challenge: ch, expires: w.now.Add(webauthnSessionTTL)}
		w.tokens[tok] = t
		w.order = append(w.order, tok)
		return tok, t
	case 5:
		return "", nil
	}
	return "kx-ewr1-garbage-token", nil
}

func (w *wrWorld) finish(o wrOp) {
	u := wrUser(o.a)
	w.actor = u
	ctx := context.Background()
	tokStr, tok := w.pickToken(u, o.b)

	pw := []string{w.pw[u], w.pw[u] + "x", "", w.pw[w.otherThan(u)]}[o.c%4]

	var credID []byte
	switch k := int(o.e) % 8; {
	case k < 6:
		credID = wrPool(k)
	case k == 6:
		w.fresh++
		credID = []byte(fmt.Sprintf("kx-ewr1-fresh-%d", w.fresh))
	default:
		// the id the same user already stored via an earlier finish, if any
		for id := range w.creds[u] {
			credID, _ = hex.DecodeString(id)
			break
		}
		if credID == nil {
			credID = wrPool(7)
		}
	}
	att := &wrAttest{credID: credID}
	switch o.d % 4 {
	case 0, 3:
		att.accept = true
		if tok != nil {
			att.challenge = tok.challenge
		}
	case 1:
		att.accept = false
		if tok != nil {
			att.challenge = tok.challenge
		}
	case 2:
		att.accept = true
		att.challenge = "kx-ewr1-other-ceremony"
	}

	name := wrName(o.a>>1, u)
	trimmed := strings.TrimSpace(name)

	// ---- the model's verdict ----
	// Refused before re-auth and before the ceremony row: an over-long name, and a
	// full account (neither burns a grant or the ceremony).
	earlyRefusal := utf8.RuneCountInString(trimmed) > wrModelNameMax || len(w.creds[u]) >= wrModelCap
	pwOK := pw == w.pw[u]
	reauthOK := !earlyRefusal && pwOK && (!w.enrolled[u] || w.grants[u] > 0)
	consumedGrant := reauthOK && w.enrolled[u]
	rowValid := !earlyRefusal && tok != nil && !tok.used && w.now.Before(tok.expires)
	wantStore := reauthOK && rowValid && tok.purpose == "register" && tok.user == u && att.accept && att.challenge == tok.challenge
	idHex := hex.EncodeToString(credID)
	exists := w.creds[1][idHex] || w.creds[2][idHex]
	wantOK := wantStore && !exists

	// ---- the real thing ----
	before := w.rp.finishes
	row, err := w.c.FinishWebAuthnRegistration(ctx, u, tokStr, name, pw, att)

	// ---- model update ----
	if consumedGrant {
		w.grants[u] = 0 // ConsumeMFAStepUpGrant consumes EVERY live grant of the purpose
	}
	if reauthOK && rowValid {
		tok.used = true
	}
	if wantOK {
		w.creds[u][idHex] = true
		if !w.enrolled[u] {
			w.enrolled[u] = true
			w.grants[u] = 0
		}
		w.audits[u]++
	}

	// ---- compare ----
	switch {
	case wantOK && err != nil:
		w.bad("finish by user %d refused a registration the model allows: %v", u, err)
	case !wantOK && err == nil:
		w.bad("finish by user %d succeeded; model refuses it (reauth=%v rowValid=%v rowOwner/purpose ok=%v attest ok=%v idTaken=%v)",
			u, reauthOK, rowValid, tok != nil && tok.purpose == "register" && tok.user == u, att.accept && tok != nil && att.challenge == tok.challenge, exists)
	}
	if err == nil && row != nil && row.Name != trimmed {
		w.bad("finish by user %d stored the name %q, want the trimmed %q", u, row.Name, trimmed)
	}
	if err == nil && row != nil && (row.UserID != u || !bytes.Equal(row.CredentialID, credID)) {
		w.bad("finish by user %d returned a row for user %d id %x", u, row.UserID, row.CredentialID)
	}
	if err != nil {
		w.checkNoLeak(u, err.Error())
	}
	if !wantStore && w.rp.finishes != before && !(reauthOK && rowValid && tok.purpose == "register" && tok.user == u) {
		w.bad("the relying party was reached by a finish that had not passed re-auth and the session check")
	}
	w.compare()
}

func (w *wrWorld) checkNoLeak(u uint, text string) {
	for id := range w.creds[w.otherThan(u)] {
		raw, _ := hex.DecodeString(id)
		for _, enc := range []string{id, base64.RawURLEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw), string(raw)} {
			if strings.Contains(text, enc) {
				w.bad("an error returned to user %d contains user %d's credential id (%q)", u, w.otherThan(u), enc)
			}
		}
	}
}

func (w *wrWorld) compare() {
	ctx := context.Background()
	for _, u := range []uint{1, 2} {
		var rows []models.WebAuthnCredential
		if err := w.db.Where("user_id = ?", u).Find(&rows).Error; err != nil {
			wrT.Fatalf("read creds: %v", err)
		}
		got := map[string]bool{}
		for _, r := range rows {
			k := hex.EncodeToString(r.CredentialID)
			if got[k] {
				w.bad("user %d stores credential id %x twice", u, r.CredentialID)
			}
			got[k] = true
			var c wrStubCred
			if json.Unmarshal(r.CredentialBlob, &c) != nil || !bytes.Equal(c.ID, r.CredentialID) {
				w.bad("user %d's row %x has a blob that does not carry its own id", u, r.CredentialID)
			}
		}
		if !wrSetEq(w.creds[u], got) {
			w.bad("user %d stores %v, model says %v", u, wrKeys(got), wrKeys(w.creds[u]))
		}
		user, err := w.c.storage.GetUser(ctx, u)
		if err != nil {
			wrT.Fatalf("read user: %v", err)
		}
		if user.WebAuthnEnabled != w.enrolled[u] {
			w.bad("user %d WebAuthnEnabled=%v, model %v", u, user.WebAuthnEnabled, w.enrolled[u])
		}
		var live int64
		w.db.Model(&models.MFAStepUpGrant{}).Where("user_id = ? AND purpose = ? AND consumed_at IS NULL", u, models.MFAStepUpPurposeReauth).Count(&live)
		if int(live) != w.grants[u] {
			w.bad("user %d has %d live re-auth grants, model %d", u, live, w.grants[u])
		}
		var aud int64
		w.db.Model(&models.AuditEvent{}).Where("event_type = ? AND user_id = ?", "webauthn.registered", u).Count(&aud)
		if int(aud) != w.audits[u] {
			w.bad("user %d has %d webauthn.registered rows, model %d", u, aud, w.audits[u])
		}
	}
	var total int64
	w.db.Model(&models.AuditEvent{}).Where("event_type = ?", "webauthn.registered").Count(&total)
	if int(total) != w.audits[1]+w.audits[2] {
		w.bad("%d webauthn.registered rows in total, model %d", total, w.audits[1]+w.audits[2])
	}
	for tok, t := range w.tokens {
		var row models.WebAuthnSession
		if err := w.db.Where("token_hash = ?", sha256Hex(tok)).First(&row).Error; err != nil {
			wrT.Fatalf("read ceremony row: %v", err)
		}
		if (row.UsedAt != nil) != t.used {
			w.bad("ceremony row for user %d (%s) used=%v, model %v", t.user, t.purpose, row.UsedAt != nil, t.used)
		}
		if row.UserID != t.user || row.Purpose != t.purpose {
			w.bad("ceremony row is owned by user %d purpose %q, issued for user %d purpose %q", row.UserID, row.Purpose, t.user, t.purpose)
		}
	}
}

func wrSetEq(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func wrKeys(m map[string]bool) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// wrRun executes a decoded program and returns the oracle violations.
func wrRun(t testing.TB, setup byte, ops []wrOp, mut wrMutant) []string {
	return wrRunW(t, setup, ops, mut).viol
}

func wrRunW(t testing.TB, setup byte, ops []wrOp, mut wrMutant) *wrWorld {
	wrT = t
	w := newWRWorld(t, setup, mut)
	for _, o := range ops {
		switch o.kind % 4 {
		case wrOpBegin:
			w.begin(o)
		case wrOpFinish:
			w.finish(o)
		case wrOpGrant:
			w.grant(o)
		case wrOpAdvance:
			w.advance(o)
		}
		if len(w.viol) > 0 {
			break
		}
	}
	return w
}

// ---- Known findings ----

// wrKnown is a triaged, still-open finding the fuzz body does not report (the
// native fuzzer stops at its first failure). Each entry has a reproducer test that
// goes red when the finding is fixed. (The hostile package's Known type needs an
// HTTP Harness; this target has none, so the same discipline is kept locally.)
type wrKnown struct {
	id, class string
	match     func(viol string) bool
}

// Currently empty: EWR1-NO-CREDENTIAL-CAP was fixed (#5670) and its reproducer is the
// plain regression TestFinishWebAuthnRegistration_CredentialCapAndFreedSlot.
var wrKnowns = []wrKnown{}

func wrIsKnown(v string) string {
	for _, k := range wrKnowns {
		if k.match != nil && k.match(v) {
			return k.id
		}
	}
	return ""
}

// ---- the fuzz target ----

func FuzzFinishWebAuthnRegistration(f *testing.F) {
	op := func(kind, a, b, c, d, e byte) wrOp { return wrOp{kind, a, b, c, d, e} }
	seeds := []struct {
		setup byte
		ops   []wrOp
	}{
		// begin + finish, right password, accepted, fresh id
		{0, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 6)}},
		// replay of the same token
		{0, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 6), op(1, 0, 0, 0, 0, 6)}},
		// B holds pool id 0; A registers it
		{1, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 0)}},
		// A uses B's token
		{1, []wrOp{op(0, 1, 0, 0, 0, 0), op(1, 0, 1, 0, 0, 6)}},
		// wrong password then right password, same token
		{0, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 0, 0, 1, 0, 6), op(1, 0, 0, 0, 0, 6)}},
		// enrolled A without a grant, then with a re-auth grant, then with an ambient one
		{4, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 6), op(2, 0, 1, 0, 0, 0), op(1, 0, 0, 0, 0, 6), op(2, 0, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 6)}},
		// expiry boundary
		{0, []wrOp{op(0, 0, 0, 0, 0, 0), op(3, 3, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 6)}},
		// rejected attestation consumes the row
		{0, []wrOp{op(0, 0, 0, 0, 1, 0), op(1, 0, 0, 0, 1, 6), op(1, 0, 0, 0, 0, 6)}},
		// the cap: A one below it registers, then is full (finish, Begin, finish refused)
		{8, []wrOp{op(0, 0, 0, 0, 0, 0), op(0, 0, 0, 0, 0, 0), op(2, 0, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 6), op(2, 0, 0, 0, 0, 0), op(1, 0, 2, 0, 0, 6), op(0, 0, 0, 0, 0, 0)}},
		// A is already at the cap: Begin and Finish refuse
		{16, []wrOp{op(0, 0, 0, 0, 0, 0), op(2, 0, 0, 0, 0, 0), op(1, 0, 0, 0, 0, 6)}},
		// names: 64 two-byte runes ok, 65 refused (ceremony kept), padded and tabbed trimmed
		{0, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 2*2, 0, 0, 0, 6), op(1, 2*1, 0, 0, 0, 6)}},
		{0, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 2*4, 0, 0, 0, 6), op(1, 2*3, 0, 0, 0, 6)}},
		{0, []wrOp{op(0, 0, 0, 0, 0, 0), op(1, 2*6, 0, 0, 0, 6)}},
		// login-purpose row for the same user
		{0, []wrOp{op(1, 0, 4, 0, 0, 6)}},
	}
	for _, s := range seeds {
		f.Add(wrEncode(s.setup, s.ops))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		setup, ops := wrDecode(data)
		for _, v := range wrRun(t, setup, ops, wrNoMutant) {
			if id := wrIsKnown(v); id != "" {
				t.Logf("KNOWN[%s]: %s", id, v)
				continue
			}
			t.Fatalf("%s", v)
		}
	})
}
