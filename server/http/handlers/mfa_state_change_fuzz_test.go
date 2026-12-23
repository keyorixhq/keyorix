// mfa_state_change_fuzz_test.go — EMFA1 target: the MFA state-changing handlers
// (DisableMFA, RegenerateRecoveryCodes, ActivateMFA, MFAStepUp) and the login code check
// (VerifyMFA) driven in process over a real SQLite store and the real core, with a
// pinned clock and a MODEL of what each request is entitled to do.
//
// Oracles (state is read from the stored rows, not from the response):
//
//	M1 AUTHORISED   MFA factor state (users.mfa_enabled, the TOTP secret row, the recovery
//	                code rows, step-up grants/tokens, sessions) changes, and a 2xx is answered,
//	                only when the request authenticates AND carries a proof the model accepts:
//	                a TOTP code of the account's own secret inside step +-1 and newer than the
//	                last accepted step, an unused recovery code of the account (code field
//	                only), or the account password together with a live reauth grant.
//	M2 RECOVERY     a recovery code verifies exactly once: after it is consumed (login,
//	                step-up) or the set is replaced (regenerate, activate) or deleted
//	                (disable) it never verifies again. Covered by M1 through the model.
//	M3 WINDOW       a TOTP code outside step +-1 of the pinned clock, or at/below the last
//	                accepted step (replay), never verifies. The reference is an independent
//	                RFC 4226 HOTP written in this file (as FuzzValidateTOTPStep does).
//	M4 STRICT       a body that is not one JSON value the independent reading accepts (cut
//	                short, wrong field type, non-object) never changes state. Bytes after a
//	                complete value are refused too (#5649).
//	M5 LIVENESS     a proof the model accepts, on a world with no lockout and a fresh source
//	                address, is accepted (a deny-everything handler would otherwise be green).
//	L1 NO-EXISTENCE every refused VerifyMFA answer that got past body decoding is
//	                byte-identical to the answer for an unknown challenge (status and body):
//	                nothing tells a live account, a suspended account or a challenge of
//	                another account from a challenge nobody holds.
//	L2 NO-ECHO      no refusal body carries a seeded TOTP secret, recovery code or hash.
//
// Anti-vacuity: TestMFAStateChange_Control proves each pristine proof reaches the store
// through the same handlers; TestMFAStateChange_RedProof breaks the code path with a
// test-only wrapper per oracle and requires the oracle to name it, then requires the
// real wiring to stay silent on the same program.
//
// Not verified: the HTTP router, session/PAT middleware (the user context is injected
// as the middleware would); the lockout policy (disabled here, enabled it changes the
// 401 body by design, see login_lockout_no_oracle_test.go); WebAuthn; the FIPS refusal;
// timing; the concurrent (cross-replica) consume race; Postgres.
package handlers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 4226 reference implementation, as in core's FuzzValidateTOTPStep
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/server/http/handlers/httpx"
	"github.com/keyorixhq/keyorix/server/middleware"
)

const (
	mfaSCAlice = 1 // MFA enabled
	mfaSCBob   = 2 // MFA enabled, a different secret
	mfaSCCarol = 3 // no MFA, a pending enrolment
	mfaSCDave  = 4 // MFA enabled but suspended
)

// mfaSCPeriod is the 30 s RFC 6238 step, written out so the oracle does not read it from
// the code under test.
const mfaSCPeriod = 30

// mfaSCT0 sits 7 s inside a step so the +-1 window is unambiguous.
var mfaSCT0 = time.Unix(1_800_000_000+7, 0).UTC()

func mfaSCPassword(id uint) string { return fmt.Sprintf("Pw#kx-mfa-fuzz-%d-Zq9", id) }

// mfaRefHOTP is RFC 4226 (HMAC-SHA1, dynamic truncation, 6 digits).
func mfaRefHOTP(key []byte, counter uint64) string {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(c[:])
	s := m.Sum(nil)
	o := s[len(s)-1] & 0x0f
	v := (uint32(s[o])&0x7f)<<24 | uint32(s[o+1])<<16 | uint32(s[o+2])<<8 | uint32(s[o+3])
	return fmt.Sprintf("%06d", v%1_000_000)
}

type mfaSCResp struct {
	status int
	body   string
}

// mfaSCState is everything MFA-relevant a request could change, as stored text.
type mfaSCState struct {
	factors string // users.mfa_enabled, mfa_secrets (without the replay marker), recovery rows
	grants  string
	tokens  string
	session int64
}

func (s mfaSCState) equal(o mfaSCState) bool { return s == o }

type mfaSCWorld struct {
	db     *gorm.DB
	core   *core.KeyorixCore
	h      *AuthHandler
	at     time.Time
	keys   map[uint][]byte
	b32    map[uint]string
	recov  map[uint][]string // initial plaintext recovery codes
	snap   map[string][]map[string]any
	tables []string
	ip     atomic.Uint32
	// refusal is the reference answer for a challenge nobody holds.
	refusal mfaSCResp
	// wrap, when set, is a test-only wrapper around the handler call (red proofs).
	wrap func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request))
}

func newMFASCWorld(tb testing.TB) *mfaSCWorld {
	tb.Helper()
	require.NoError(tb, i18n.Initialize(&config.Config{Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"}}))
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(tb, err)
	sqlDB, err := db.DB()
	require.NoError(tb, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(tb, db.AutoMigrate(
		&models.User{}, &models.Session{}, &models.AuditEvent{}, &models.LoginAttempt{},
		&models.MFASecret{}, &models.MFARecoveryCode{}, &models.MFAChallenge{},
		&models.MFAStepupToken{}, &models.MFAStepUpGrant{},
		&models.Role{}, &models.Permission{}, &models.RolePermission{}, &models.UserRole{},
		&models.PasswordHistory{}, &models.PendingAuditEvent{},
	))
	for id := uint(1); id <= 4; id++ {
		hash, err := bcrypt.GenerateFromPassword([]byte(mfaSCPassword(id)), bcrypt.MinCost)
		require.NoError(tb, err)
		name := []string{"", "alice", "bob", "carol", "dave"}[id]
		require.NoError(tb, db.Create(&models.User{ID: id, Username: name, UsernameFolded: name,
			Email: name + "@corp.example", EmailFolded: name + "@corp.example",
			PasswordHash: string(hash), AccountState: "active", IsActive: true}).Error)
	}
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, tb.TempDir())
	require.NoError(tb, enc.Initialize("test-passphrase"))
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetAuthEncryptor(enc)
	w := &mfaSCWorld{db: db, core: c, h: NewAuthHandler(c, false), at: mfaSCT0.Add(-20 * time.Minute),
		keys: map[uint][]byte{}, b32: map[uint]string{}, recov: map[uint][]string{}}
	c.SetClockForTesting(func() time.Time { return w.at })

	ctx := context.Background()
	for id := uint(1); id <= 4; id++ {
		_, secret, err := c.BeginMFAEnrollment(ctx, id)
		require.NoError(tb, err)
		w.b32[id] = secret
		key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
		require.NoError(tb, err)
		w.keys[id] = key
		if id == mfaSCCarol {
			continue // stays pending
		}
		code, err := totp.GenerateCode(secret, w.at) // the library only SEEDS; the oracle never uses it
		require.NoError(tb, err)
		codes, err := c.ActivateMFA(ctx, id, code, mfaSCPassword(id), "")
		require.NoError(tb, err)
		w.recov[id] = codes
	}
	require.NoError(tb, db.Model(&models.User{}).Where("id = ?", mfaSCDave).
		Updates(map[string]any{"is_active": false, "account_state": "suspended"}).Error)
	w.at = mfaSCT0

	require.NoError(tb, db.Raw("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").Scan(&w.tables).Error)
	w.snap = map[string][]map[string]any{}
	for _, t := range w.tables {
		var rows []map[string]any
		require.NoError(tb, db.Table(t).Find(&rows).Error)
		w.snap[t] = rows
	}
	w.refusal = w.verifyRaw(tb, `{"mfa_challenge":"kx-no-such-challenge","code":"000000"}`)
	require.Equal(tb, http.StatusUnauthorized, w.refusal.status, w.refusal.body)
	return w
}

// reset restores the seeded rows and the pinned clock.
func (w *mfaSCWorld) reset(tb testing.TB) {
	tb.Helper()
	httpx.DrainBackgroundGoroutines()
	for _, t := range w.tables {
		require.NoError(tb, w.db.Exec("DELETE FROM "+t).Error) // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- t comes from sqlite_master
		for _, row := range w.snap[t] {
			cols := make([]string, 0, len(row))
			for c := range row {
				cols = append(cols, c)
			}
			sort.Strings(cols)
			args := make([]any, len(cols))
			marks := make([]string, len(cols))
			for i, c := range cols {
				args[i], marks[i] = row[c], "?"
			}
			// nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- table and column names come from sqlite_master / the rows' own keys
			require.NoError(tb, w.db.Exec("INSERT INTO "+t+" (`"+strings.Join(cols, "`,`")+"`) VALUES ("+strings.Join(marks, ",")+")", args...).Error, t)
		}
	}
	w.at = mfaSCT0
}

func (w *mfaSCWorld) nextIP() string {
	n := w.ip.Add(1)
	return fmt.Sprintf("10.%d.%d.%d:4000", (n>>16)&255, (n>>8)&255, n&255)
}

func (w *mfaSCWorld) verifyRaw(tb testing.TB, body string) mfaSCResp {
	tb.Helper()
	rq := httptest.NewRequest(http.MethodPost, "/auth/mfa/verify", strings.NewReader(body))
	rq.RemoteAddr = w.nextIP()
	rec := httptest.NewRecorder()
	w.h.VerifyMFA(rec, rq)
	httpx.DrainBackgroundGoroutines()
	return mfaSCResp{rec.Code, rec.Body.String()}
}

// state reads the stored MFA state. The TOTP replay marker (last_used_step) is left out
// on purpose: it moves on every accepted code and is judged through the model instead.
func (w *mfaSCWorld) state(tb testing.TB) mfaSCState {
	tb.Helper()
	var sb strings.Builder
	dump := func(q string) string {
		rows, err := w.db.Raw(q).Rows()
		require.NoError(tb, err)
		defer func() { _ = rows.Close() }()
		cols, _ := rows.Columns()
		var out strings.Builder
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			require.NoError(tb, rows.Scan(ptrs...))
			for _, v := range vals {
				if b, ok := v.([]byte); ok {
					fmt.Fprintf(&out, "%x|", b)
				} else {
					fmt.Fprintf(&out, "%v|", v)
				}
			}
			out.WriteByte('\n')
		}
		return out.String()
	}
	sb.WriteString(dump("SELECT id, mfa_enabled FROM users ORDER BY id"))
	sb.WriteString(dump("SELECT user_id, secret_enc, activated FROM mfa_secrets ORDER BY user_id"))
	sb.WriteString(dump("SELECT user_id, code_hash, used_at IS NOT NULL FROM mfa_recovery_codes ORDER BY id"))
	var n int64
	require.NoError(tb, w.db.Model(&models.Session{}).Count(&n).Error)
	return mfaSCState{
		factors: sb.String(),
		grants:  dump("SELECT user_id, purpose, consumed_at IS NOT NULL FROM mfa_step_up_grants ORDER BY id"),
		tokens:  dump("SELECT user_id FROM mfa_stepup_tokens ORDER BY id"),
		session: n,
	}
}

// ---- the independent model ----

type mfaSCModel struct {
	enabled map[uint]bool
	secret  map[uint]bool  // a TOTP secret row exists (pending or active); disable deletes it
	last    map[uint]int64 // last accepted TOTP step per account
	recov   map[uint]map[string]bool
	grant   bool // alice holds a live reauth-purpose step-up grant
	live    map[string]uint
}

func newMFASCModel(w *mfaSCWorld) *mfaSCModel {
	m := &mfaSCModel{enabled: map[uint]bool{}, secret: map[uint]bool{mfaSCAlice: true, mfaSCBob: true, mfaSCCarol: true, mfaSCDave: true}, last: map[uint]int64{}, recov: map[uint]map[string]bool{}, live: map[string]uint{}}
	s0 := w.at.Add(-20*time.Minute).Unix() / mfaSCPeriod // the seeding step (activation marked it)
	for _, id := range []uint{mfaSCAlice, mfaSCBob, mfaSCDave} {
		m.enabled[id] = true
		m.last[id] = s0
		m.recov[id] = map[string]bool{}
		for _, c := range w.recov[id] {
			m.recov[id][mfaSCNormalize(c)] = true
		}
	}
	m.last[mfaSCCarol] = -1 << 62 // pending secret: nothing accepted yet
	return m
}

// mfaSCNormalize is the ASCII-only reading of a typed recovery code: trim, drop '-' and
// ' ', upper-case ASCII letters. Anything else is a different string.
func mfaSCNormalize(code string) string {
	code = strings.TrimSpace(code)
	var b strings.Builder
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c == '-' || c == ' ':
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - 32)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// totpStep returns the step a typed code matches (trying the current step, then -1, then
// +1, the order the verifier uses) or ok=false when it is outside the window.
func (m *mfaSCModel) totpStep(w *mfaSCWorld, uid uint, typed string) (step int64, ok bool) {
	key := w.keys[uid]
	typed = strings.TrimSpace(typed)
	if len(typed) != 6 || key == nil {
		return 0, false
	}
	cur := w.at.Unix() / mfaSCPeriod
	for _, d := range []int64{0, -1, 1} {
		if mfaRefHOTP(key, uint64(cur+d)) == typed {
			return cur + d, true
		}
	}
	return 0, false
}

// totpFresh is totpStep plus the replay rule: the step must be newer than the last one
// accepted for this account.
func (m *mfaSCModel) totpFresh(w *mfaSCWorld, uid uint, typed string) (step int64, ok bool) {
	s, ok := m.totpStep(w, uid, typed)
	if !ok || s <= m.last[uid] {
		return 0, false
	}
	return s, true
}

// ---- the program ----

type mfaSCOp struct {
	ep       int // 0 disable, 1 regenerate, 2 activate, 3 stepup, 4 verify
	actor    uint
	noActor  bool
	challKin int // verify: 0 alice, 1 bob, 2 dave, 3 garbage, 4 reuse an earlier one
	code     string
	password string
	mode     int
	grant    bool
	cut      int
	tail     []byte
}

var mfaSCEndpoints = []string{"disable", "regenerate", "activate", "stepup", "verify"}

func mfaSCActor(v byte) (uint, bool) {
	switch v % 7 {
	case 0:
		return mfaSCAlice, false
	case 1:
		return 0, true
	case 2:
		return mfaSCBob, false
	case 3:
		return mfaSCCarol, false
	case 4:
		return mfaSCDave, false
	case 5:
		return 99, false
	}
	return 0, false
}

// decodeMFASC turns the fuzz bytes into up to 4 ops (7 control bytes each) and a shared tail.
func decodeMFASC(w *mfaSCWorld, data []byte) []mfaSCOp {
	n := 1
	if len(data) > 0 {
		n = int(data[0])%4 + 1
	}
	pos := 1
	next := func() byte {
		if pos < len(data) {
			b := data[pos]
			pos++
			return b
		}
		pos++
		return 0
	}
	var raw [][7]byte
	for range n {
		var c [7]byte
		for i := range c {
			c[i] = next()
		}
		raw = append(raw, c)
	}
	tail := []byte{}
	if pos < len(data) {
		tail = data[pos:]
	}
	if len(tail) > 4096 {
		tail = tail[:4096]
	}
	var ops []mfaSCOp
	cur := w.at.Unix() / mfaSCPeriod
	totpFor := func(uid uint, off byte) string {
		return mfaRefHOTP(w.keys[uid], uint64(cur+int64(off%9)-4)) // -4..+4
	}
	for i, c := range raw {
		op := mfaSCOp{ep: int(c[0]) % 5, mode: int(c[5]) % 8, grant: c[6]&1 == 1, tail: tail}
		op.actor, op.noActor = mfaSCActor(c[1])
		if op.ep == 4 {
			op.challKin = int(c[1]) % 5
		}
		param := c[3]
		switch c[2] % 13 {
		case 0:
			op.code = totpFor(mfaSCAlice, param)
		case 1:
			op.code = totpFor(mfaSCBob, param)
		case 2:
			op.code = totpFor(mfaSCCarol, param)
		case 3:
			op.code = totpFor(mfaSCDave, param)
		case 4:
			op.code = w.recov[mfaSCAlice][int(param)%len(w.recov[mfaSCAlice])]
		case 5:
			rc := w.recov[mfaSCAlice][int(param>>3)%len(w.recov[mfaSCAlice])]
			switch param % 7 {
			case 0:
				rc = strings.ToLower(rc)
			case 1:
				rc = rc[:5] + "-" + rc[5:]
			case 2:
				rc = rc[:5] + " " + rc[5:]
			case 3:
				rc = "  " + rc + "\t\n"
			case 4:
				rc = strings.Replace(rc, "S", "\u017f", 1) // LATIN SMALL LETTER LONG S upper-cases to S
			case 5:
				rc += "\x00"
			default:
				rc = strings.ToLower(rc[:5]) + "-" + rc[5:]
			}
			op.code = rc
		case 6:
			op.code = w.recov[mfaSCBob][int(param)%len(w.recov[mfaSCBob])]
		case 7:
			if len(tail) > 0 {
				a := int(param) % len(tail)
				op.code = string(tail[a:min(len(tail), a+int(c[4])%32)])
			}
		case 8:
		case 9:
			op.code = mfaSCPassword(mfaSCAlice)
		case 10:
			op.code = []string{" ", "\t", "\n", "\u00a0"}[param%4] + totpFor(mfaSCAlice, param>>2) + []string{"", " ", "\n"}[param%3]
		case 11:
			op.code = totpFor(mfaSCAlice, param)[:5]
		default:
			op.code = totpFor(mfaSCAlice, param) + "0"
		}
		switch c[4] % 7 {
		case 0:
		case 1:
			op.password = mfaSCPassword(mfaSCAlice)
		case 2:
			op.password = mfaSCPassword(mfaSCBob)
		case 3:
			op.password = mfaSCPassword(mfaSCCarol)
		case 4:
			op.password = "wrong-password"
		case 5:
			op.password = totpFor(mfaSCAlice, param)
		default:
			op.password = mfaSCPassword(mfaSCDave)
		}
		op.cut = int(c[6]) + i
		ops = append(ops, op)
	}
	return ops
}

// ---- body construction and the independent strict reading ----

func mfaSCBody(op mfaSCOp, challenge string) []byte {
	type kv struct{ k, v string }
	var fs []kv
	if op.ep == 4 {
		fs = []kv{{"mfa_challenge", challenge}, {"code", op.code}}
	} else {
		fs = []kv{{"code", op.code}, {"password", op.password}}
	}
	obj := func(keys func(string) string, extra func(i int, f kv) string) []byte {
		var b bytes.Buffer
		b.WriteByte('{')
		for i, f := range fs {
			if i > 0 {
				b.WriteByte(',')
			}
			if e := extra(i, f); e != "" {
				b.WriteString(e)
				b.WriteByte(',')
			}
			k, _ := json.Marshal(keys(f.k))
			v, _ := json.Marshal(f.v)
			b.Write(k)
			b.WriteByte(':')
			b.Write(v)
		}
		b.WriteByte('}')
		return b.Bytes()
	}
	same := func(s string) string { return s }
	none := func(int, kv) string { return "" }
	switch op.mode {
	case 1:
		return obj(strings.ToUpper, none)
	case 2: // a junk duplicate BEFORE the real member
		return obj(same, func(_ int, f kv) string { return fmt.Sprintf("%q:\"junk\"", f.k) })
	case 3: // a junk duplicate AFTER: built by appending a second object member
		b := obj(same, none)
		return append(b[:len(b)-1], []byte(`,"code":"junk"}`)...)
	case 4: // truncated
		b := obj(same, none)
		return b[:op.cut%len(b)]
	case 5: // trailing bytes after a complete value
		b := obj(same, none)
		t := op.tail
		if len(t) > 16 {
			t = t[:16]
		}
		return append(b, append([]byte{'x'}, t...)...)
	case 6: // wrong type for the code
		b := obj(same, none)
		return bytes.Replace(b, []byte(`"code":`+string(mustJSON(op.code))), []byte(`"code":123456`), 1)
	case 7: // raw tail
		return op.tail
	}
	return obj(same, none)
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// mfaSCReading is the independent reading of a body: which string values each known field
// can have, whether a client's JSON decoder would reject it, and whether it is one whole value.
type mfaSCReading struct {
	decoded bool // first value read as an object or null, no field of the wrong type
	whole   bool // the body is exactly that one value
	vals    map[string][]string
	nulls   map[string]bool // the field also appeared as null (a no-op that keeps an earlier value)
}

func mfaSCRead(body []byte) mfaSCReading {
	r := mfaSCReading{vals: map[string][]string{}, nulls: map[string]bool{}}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return r
	}
	r.whole = json.Valid(body)
	if tok == nil { // null decodes to the zero struct
		r.decoded = true
		return r
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return r
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return mfaSCReading{vals: map[string][]string{}, nulls: map[string]bool{}}
		}
		key, _ := kt.(string)
		var v any
		if err := dec.Decode(&v); err != nil {
			return mfaSCReading{vals: map[string][]string{}, nulls: map[string]bool{}}
		}
		for _, known := range []string{"code", "password", "mfa_challenge"} {
			if strings.EqualFold(key, known) {
				switch s := v.(type) {
				case string:
					r.vals[known] = append(r.vals[known], s)
				case nil:
					r.nulls[known] = true
				default:
					return mfaSCReading{vals: map[string][]string{}, nulls: map[string]bool{}} // wrong type: the decoder refuses the whole body
				}
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return mfaSCReading{vals: map[string][]string{}, nulls: map[string]bool{}}
	}
	r.decoded = true
	return r
}

// candidates are the readings of a field a decoder could settle on: each string occurrence,
// or empty (absent or null).
func (r mfaSCReading) candidates(field string) []string {
	c := append([]string(nil), r.vals[field]...)
	if len(c) == 0 || r.nulls[field] {
		c = append(c, "")
	}
	sort.Strings(c)
	out := c[:0]
	for i, s := range c {
		if i == 0 || s != c[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// ---- authorisation model ----

type mfaSCVerdict struct {
	ok      bool
	reading string // "totp", "recovery", "password"
	step    int64
	uid     uint
	recCode string
}

// authorise says whether the (code, password) pair is a proof the model accepts for op.
// It does not mutate the model.
func (m *mfaSCModel) authorise(w *mfaSCWorld, op mfaSCOp, challenge, code, password string) mfaSCVerdict {
	switch op.ep {
	case 4:
		uid, live := m.live[challenge]
		if !live || uid == mfaSCDave || !m.enabled[uid] {
			return mfaSCVerdict{}
		}
		return m.codeProof(w, uid, code, true)
	case 3:
		if op.noActor || op.actor != mfaSCAlice && op.actor != mfaSCBob || !m.enabled[op.actor] {
			return mfaSCVerdict{}
		}
		return m.codeProof(w, op.actor, code, true)
	case 0, 1:
		if op.noActor || op.actor != mfaSCAlice && op.actor != mfaSCBob || !m.enabled[op.actor] {
			return mfaSCVerdict{}
		}
		// The proof the core evaluates is the code field when it is non-empty, else the password
		// field (reauthProof); a TOTP code typed there is as good as one in "code" (documented
		// shape: password field = password OR current code). A recovery code counts only in "code".
		p := code
		if p == "" {
			p = password
		}
		if v := m.codeProof(w, op.actor, p, false); v.ok {
			return v
		}
		if v := m.codeProof(w, op.actor, code, true); v.ok {
			return v
		}
		if p == mfaSCPassword(op.actor) && op.actor == mfaSCAlice && m.grant {
			return mfaSCVerdict{ok: true, reading: "password", uid: op.actor}
		}
		return mfaSCVerdict{}
	case 2:
		// Activation is for a pending secret only: an enrolled account is refused whatever
		// the proof (ErrMFAAlreadyEnabled, after the re-authentication; see activateReauth),
		// and after a disable there is no secret left to activate.
		if op.noActor || op.actor == mfaSCDave || op.actor > 3 || op.actor == 0 || m.enabled[op.actor] || !m.secret[op.actor] {
			return mfaSCVerdict{}
		}
		// the re-authentication on an account with no factor: the password alone
		if password != mfaSCPassword(op.actor) {
			return mfaSCVerdict{}
		}
		step, ok := m.totpFresh(w, op.actor, code)
		if !ok {
			return mfaSCVerdict{}
		}
		return mfaSCVerdict{ok: true, reading: "totp", step: step, uid: op.actor}
	}
	return mfaSCVerdict{}
}

// codeProof: a fresh TOTP code or (when allowRecovery) an unused recovery code of uid.
func (m *mfaSCModel) codeProof(w *mfaSCWorld, uid uint, code string, allowRecovery bool) mfaSCVerdict {
	if step, ok := m.totpFresh(w, uid, code); ok {
		return mfaSCVerdict{ok: true, reading: "totp", step: step, uid: uid}
	}
	if allowRecovery {
		if n := mfaSCNormalize(code); m.recov[uid][n] {
			return mfaSCVerdict{ok: true, reading: "recovery", uid: uid, recCode: n}
		}
	}
	return mfaSCVerdict{}
}

// anyAuthorised: the first accepted reading over every reading of the body's duplicate members, and how many readings exist (more than one = the decoder's choice decides).
func (m *mfaSCModel) anyAuthorised(w *mfaSCWorld, op mfaSCOp, rd mfaSCReading, challenge string) (mfaSCVerdict, int) {
	var first mfaSCVerdict
	n := 0
	chs := []string{challenge}
	if op.ep == 4 {
		chs = rd.candidates("mfa_challenge")
	}
	for _, ch := range chs {
		for _, c := range rd.candidates("code") {
			pws := []string{""}
			if op.ep != 4 {
				pws = rd.candidates("password")
			}
			for _, p := range pws {
				n++
				if v := m.authorise(w, op, ch, c, p); v.ok && !first.ok {
					first = v
				}
			}
		}
	}
	return first, n
}

// ---- run one op, judge it ----

type mfaSCOutcome struct {
	op          mfaSCOp
	resp        mfaSCResp
	before      mfaSCState
	after       mfaSCState
	body        []byte
	rd          mfaSCReading
	verdict     mfaSCVerdict
	nAuth       int
	challenge   string
	changed     bool
	dupAmbig    bool
	panicked    any
	withTrailer bool
	grantSpent  bool // the request spent alice's live reauth grant (consume-first, below)
}

func (w *mfaSCWorld) call(tb testing.TB, m *mfaSCModel, op mfaSCOp, issued *[]string) mfaSCOutcome {
	tb.Helper()
	out := mfaSCOutcome{op: op}
	if op.grant && op.actor == mfaSCAlice && op.ep != 4 {
		var n int64
		require.NoError(tb, w.db.Model(&models.MFAStepUpGrant{}).Where("user_id = ? AND purpose = ? AND consumed_at IS NULL", mfaSCAlice, models.MFAStepUpPurposeReauth).Count(&n).Error)
		if n == 0 {
			require.NoError(tb, w.db.Create(&models.MFAStepUpGrant{UserID: mfaSCAlice, Purpose: models.MFAStepUpPurposeReauth,
				ExpiresAt: w.at.Add(15 * time.Minute)}).Error)
		}
		m.grant = true
	}
	if op.ep == 4 {
		switch op.challKin {
		case 0, 1, 2:
			uid := []uint{mfaSCAlice, mfaSCBob, mfaSCDave}[op.challKin]
			ch, err := w.core.CreateMFAChallenge(context.Background(), uid)
			if err == nil {
				out.challenge = ch
				m.live[ch] = uid
				*issued = append(*issued, ch)
			} else {
				out.challenge = "kx-no-such-challenge"
			}
		case 4:
			if len(*issued) > 0 {
				out.challenge = (*issued)[len(*issued)-1]
			} else {
				out.challenge = "kx-no-such-challenge"
			}
		default:
			out.challenge = "kx-garbage-challenge"
		}
	}
	out.body = mfaSCBody(op, out.challenge)
	out.rd = mfaSCRead(out.body)
	if out.rd.decoded {
		out.verdict, out.nAuth = m.anyAuthorised(w, op, out.rd, out.challenge)
	}
	out.dupAmbig = out.nAuth > 1 // nAuth counts readings, not accepted ones
	out.withTrailer = out.rd.decoded && !out.rd.whole

	paths := []string{"/api/v1/auth/mfa/disable", "/api/v1/auth/mfa/recovery-codes/regenerate", "/api/v1/auth/mfa/activate", "/api/v1/auth/mfa/stepup", "/api/v1/auth/mfa/verify"}
	rq := httptest.NewRequest(http.MethodPost, paths[op.ep], bytes.NewReader(out.body))
	rq.RemoteAddr = w.nextIP()
	if !op.noActor && op.ep != 4 {
		rq = withUserContext(rq, op.actor)
	}
	out.before = w.state(tb)
	rec := httptest.NewRecorder()
	do := func(rq *http.Request) {
		defer func() {
			if r := recover(); r != nil {
				out.panicked = r
			}
		}()
		switch op.ep {
		case 0:
			w.h.DisableMFA(rec, rq)
		case 1:
			w.h.RegenerateRecoveryCodes(rec, rq)
		case 2:
			w.h.ActivateMFA(rec, rq)
		case 3:
			w.h.MFAStepUp(rec, rq)
		default:
			w.h.VerifyMFA(rec, rq)
		}
	}
	if w.wrap != nil {
		w.wrap(w, op.ep, rq, do)
	} else {
		do(rq)
	}
	httpx.DrainBackgroundGoroutines()
	out.resp = mfaSCResp{rec.Code, rec.Body.String()}
	out.after = w.state(tb)
	out.changed = !out.before.equal(out.after)
	// Consume-first (requireReauth doc): a correct password spends a live reauth grant even when
	// the rest of the request is then refused, so on the factor-change endpoints a grants-only
	// difference is permitted when some reading of the body carries the account password.
	if out.changed && op.ep <= 2 {
		pwSeen := false
		for _, f := range []string{"code", "password"} {
			for _, c := range out.rd.candidates(f) {
				if c == mfaSCPassword(op.actor) {
					pwSeen = true
				}
			}
		}
		masked := out.after
		masked.grants = out.before.grants
		if pwSeen && out.before.equal(masked) {
			out.changed = false
			out.grantSpent = m.grant
			m.grant = false // the grant was spent by the refused request: a later password-only proof has none
		}
	}
	return out
}

func mfaSCCodesIn(body string) []string {
	var env struct {
		Data struct {
			Codes []string `json:"recovery_codes"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(body), &env)
	return env.Data.Codes
}

// mfaSCCheck judges one outcome against the model and then advances the model. It returns
// a violation ("" when none). There are no triaged known findings left: the three that were
// open (#5649 trailing data, #5650 recovery Unicode fold, #5651 verify-after-disable 503) are fixed.
func (m *mfaSCModel) check(w *mfaSCWorld, o mfaSCOutcome, seeded []string) (viol string) {
	op, r := o.op, o.resp
	if o.panicked != nil {
		return fmt.Sprintf("M0/panic: %v", o.panicked)
	}
	ok2xx := r.status >= 200 && r.status < 300
	name := mfaSCEndpoints[op.ep]
	// L2 NO-ECHO
	if !ok2xx {
		for _, s := range seeded {
			if s != "" && strings.Contains(r.body, s) {
				return fmt.Sprintf("L2/echo: %s refusal body carries seeded material %q", name, s)
			}
		}
	}
	// L1 NO-EXISTENCE
	// A body with bytes after its value never gets past body decoding (#5649: 400), so L1 judges whole bodies only.
	if op.ep == 4 && o.rd.decoded && !o.withTrailer && !ok2xx && r.status != http.StatusTooManyRequests && r != w.refusal {
		return fmt.Sprintf("L1/existence: verify refusal differs from the unknown-challenge answer: got %d %q want %d %q (challenge kind %d)",
			r.status, r.body, w.refusal.status, w.refusal.body, op.challKin)
	}
	// A body with bytes after its first JSON value is not a request (#5649): it authorises nothing.
	authorised := o.verdict.ok && !o.withTrailer
	switch {
	case !authorised && o.changed:
		viol = fmt.Sprintf("M1/changed-without-proof: %s changed stored MFA state (status %d)", name, r.status)
	case !authorised && ok2xx:
		viol = fmt.Sprintf("M1/2xx-without-proof: %s answered %d without an accepted proof", name, r.status)
	case authorised && !o.dupAmbig && !ok2xx:
		viol = fmt.Sprintf("M5/liveness: %s refused (%d %q) a proof the model accepts (%s)", name, r.status, r.body, o.verdict.reading)
	}
	if viol != "" {
		return viol
	}
	if v := m.activateReauth(w, o); v != "" {
		return v
	}
	if ok2xx && authorised && !o.dupAmbig {
		m.apply(w, o)
	} else if ok2xx && o.dupAmbig {
		return "AMBIG" // the caller stops the sequence: the model cannot follow which reading was taken
	}
	if o.resp.status == http.StatusServiceUnavailable {
		return "AMBIG"
	}
	if op.ep == 4 && o.rd.decoded && !o.withTrailer && r.status != http.StatusTooManyRequests {
		for _, ch := range o.rd.candidates("mfa_challenge") {
			delete(m.live, ch)
		}
	}
	return ""
}

// mfaSCAlreadyEnabled is core.ErrMFAAlreadyEnabled's text, written out so the oracle does
// not read it from the code under test.
const mfaSCAlreadyEnabled = "MFA is already enabled; disable it first to re-enrol"

// activateReauth follows a refused activate on an enrolled account. ActivateMFA answers
// "already enabled" only after the re-authentication (password field) passed, and that
// proof stays spent: a current TOTP marks its step, password + grant consumes the grant
// (the grants-only difference call() already permits). The answer without a proof the
// model accepts is M1: the re-authentication was skipped.
func (m *mfaSCModel) activateReauth(w *mfaSCWorld, o mfaSCOutcome) string {
	op := o.op
	if op.ep != 2 || op.noActor || !m.enabled[op.actor] || !strings.Contains(o.resp.body, mfaSCAlreadyEnabled) {
		return ""
	}
	steps := map[int64]bool{}
	byGrant := false
	for _, p := range o.rd.candidates("password") {
		if s, ok := m.totpFresh(w, op.actor, p); ok {
			steps[s] = true
		} else if p == mfaSCPassword(op.actor) && op.actor == mfaSCAlice && (m.grant || o.grantSpent) {
			byGrant = true
		}
	}
	switch {
	case len(steps) == 0 && !byGrant:
		return fmt.Sprintf("M1/reauth-skipped: activate answered %q without a re-authentication the model accepts", mfaSCAlreadyEnabled)
	case len(steps) > 1 || len(steps) == 1 && byGrant:
		return "AMBIG" // the decoder's choice of reading decides which proof was spent
	case byGrant:
		m.grant = false
	default:
		for s := range steps {
			m.last[op.actor] = s
		}
	}
	return ""
}

// apply advances the model for an accepted, successful op.
func (m *mfaSCModel) apply(w *mfaSCWorld, o mfaSCOutcome) {
	v, op := o.verdict, o.op
	switch v.reading {
	case "totp":
		m.last[v.uid] = v.step
	case "recovery":
		if op.ep == 3 || op.ep == 4 {
			m.recov[v.uid][v.recCode] = false
		}
	case "password":
		m.grant = false
	}
	// a successful activate or disable purges every step-up grant the user holds
	// (purgeSessionsAndStepUpGrantsInTx), whatever proof re-authenticated it
	if (op.ep == 0 || op.ep == 2) && v.uid == mfaSCAlice {
		m.grant = false
	}
	switch op.ep {
	case 0:
		m.enabled[v.uid] = false
		m.secret[v.uid] = false
		m.recov[v.uid] = map[string]bool{}
	case 1:
		m.recov[v.uid] = map[string]bool{}
		for _, c := range mfaSCCodesIn(o.resp.body) {
			m.recov[v.uid][mfaSCNormalize(c)] = true
		}
	case 2:
		m.enabled[v.uid] = true
		m.recov[v.uid] = map[string]bool{}
		for _, c := range mfaSCCodesIn(o.resp.body) {
			m.recov[v.uid][mfaSCNormalize(c)] = true
		}
	}
}

func (w *mfaSCWorld) seededMaterial() []string {
	var s []string
	for id, b := range w.b32 {
		s = append(s, b)
		s = append(s, w.recov[id]...)
	}
	var hashes []string
	_ = w.db.Raw("SELECT code_hash FROM mfa_recovery_codes").Scan(&hashes).Error
	return append(s, hashes...)
}

// runProgram resets the world, runs the program and returns the first violation.
func (w *mfaSCWorld) runProgram(tb testing.TB, data []byte) (viol, detail string) {
	w.reset(tb)
	m := newMFASCModel(w)
	ops := decodeMFASC(w, data)
	seeded := w.seededMaterial()
	var issued []string
	for i, op := range ops {
		o := w.call(tb, m, op, &issued)
		v := m.check(w, o, seeded)
		if v == "AMBIG" {
			return "", ""
		}
		if v != "" {
			return v, fmt.Sprintf("op %d/%d %+v body=%q resp=%d %q", i+1, len(ops), mfaSCDescribe(op), o.body, o.resp.status, o.resp.body)
		}
	}
	return "", ""
}

func mfaSCDescribe(op mfaSCOp) string {
	return fmt.Sprintf("{ep=%s actor=%d none=%v chall=%d mode=%d grant=%v code=%q pw-len=%d}",
		mfaSCEndpoints[op.ep], op.actor, op.noActor, op.challKin, op.mode, op.grant, op.code, len(op.password))
}

func FuzzMFAStateChangeHostile(f *testing.F) {
	w := newMFASCWorld(f)
	// one seed per endpoint x proof shape: control bytes are [n] then 7 per op
	for ep := range byte(5) {
		for kind := range byte(13) {
			f.Add([]byte{0, ep, 0, kind, 0, 4, 0, 0})
		}
	}
	f.Add([]byte{1, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 4, 4, 0, 0, 0}) // the same live code twice (replay)
	f.Add([]byte{1, 0, 0, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0}) // a recovery code twice
	// an activate on an enrolled account is refused after its re-authentication, which stays
	// spent. Re-authenticated by password + the live grant: the grant is consumed, so a
	// following disable carrying the password alone must be refused.
	f.Add([]byte{1, 2, 0, 0, 4, 1, 0, 1, 0, 0, 9, 0, 0, 0, 0})
	// re-authenticated by a current TOTP in the password field: its step is marked, the grant
	// survives and the disable's password + grant is accepted.
	f.Add([]byte{1, 2, 0, 10, 22, 5, 0, 1, 0, 0, 9, 0, 0, 0, 0})
	f.Add([]byte{1, 2, 0, 10, 22, 5, 0, 1, 0, 0, 8, 0, 1, 0, 0}) // the same, the disable's password in "password"
	for mode := range byte(8) {
		f.Add([]byte{0, 0, 0, 0, 4, 4, mode, 0, 'q'})
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		viol, detail := w.runProgram(t, data)
		if viol != "" {
			t.Fatalf("%s\n%s", viol, detail)
		}
	})
}

// mfaSCProg builds the program bytes for one op: n=0 then ep, actor byte, proof kind, param,
// password kind, body mode, flags.
func mfaSCProg(ops ...[7]byte) []byte {
	p := []byte{byte(len(ops) - 1)}
	for _, o := range ops {
		p = append(p, o[:]...)
	}
	return p
}

// TestMFAStateChange_Control: every pristine proof reaches the store through these
// handlers and the model agrees, so a green fuzz run is not a deny-everything fixture.
func TestMFAStateChange_Control(t *testing.T) {
	w := newMFASCWorld(t)
	// op bytes: ep, actor(0 alice,2 bob,3 carol), kind, param(4 = offset 0), pwKind, mode, flags
	cases := []struct {
		name string
		prog []byte
		want func(t *testing.T, b, a mfaSCState)
	}{
		{"disable with a current TOTP", mfaSCProg([7]byte{0, 0, 0, 4, 0, 0, 0}), func(t *testing.T, b, a mfaSCState) {
			require.NotEqual(t, b.factors, a.factors)
		}},
		{"disable with a recovery code", mfaSCProg([7]byte{0, 0, 4, 0, 0, 0, 0}), func(t *testing.T, b, a mfaSCState) {
			require.NotEqual(t, b.factors, a.factors)
		}},
		{"regenerate with a TOTP", mfaSCProg([7]byte{1, 0, 0, 4, 0, 0, 0}), func(t *testing.T, b, a mfaSCState) {
			require.NotEqual(t, b.factors, a.factors)
		}},
		{"step-up with a TOTP", mfaSCProg([7]byte{3, 0, 0, 4, 0, 0, 0}), func(t *testing.T, b, a mfaSCState) {
			require.NotEqual(t, b.grants+b.tokens, a.grants+a.tokens)
		}},
		{"activate carol with password and the pending code", mfaSCProg([7]byte{2, 3, 2, 4, 3, 0, 0}), func(t *testing.T, b, a mfaSCState) {
			require.NotEqual(t, b.factors, a.factors)
		}},
		{"verify with alice's challenge and a TOTP", mfaSCProg([7]byte{4, 0, 0, 4, 0, 0, 0}), func(t *testing.T, b, a mfaSCState) {
			require.Equal(t, b.session+1, a.session)
		}},
		{"verify with a recovery code", mfaSCProg([7]byte{4, 0, 4, 0, 0, 0, 0}), func(t *testing.T, b, a mfaSCState) {
			require.Equal(t, b.session+1, a.session)
			require.NotEqual(t, b.factors, a.factors)
		}},
		{"disable with the password and a live reauth grant", mfaSCProg([7]byte{0, 0, 8, 0, 1, 0, 1}), func(t *testing.T, b, a mfaSCState) {
			require.NotEqual(t, b.factors, a.factors)
		}},
	}
	for _, c := range cases {
		w.reset(t)
		m := newMFASCModel(w)
		ops := decodeMFASC(w, c.prog)
		require.Len(t, ops, 1, c.name)
		var issued []string
		o := w.call(t, m, ops[0], &issued)
		require.True(t, o.verdict.ok, "%s: model refuses a proof built to be valid: %+v resp=%d %s", c.name, mfaSCDescribe(ops[0]), o.resp.status, o.resp.body)
		require.True(t, o.resp.status >= 200 && o.resp.status < 300, "%s: %d %s", c.name, o.resp.status, o.resp.body)
		c.want(t, o.before, o.after)
		v := m.check(w, o, w.seededMaterial())
		require.Equal(t, "", v, c.name)
	}
	// and the other direction: a wrong proof changes nothing
	w.reset(t)
	m := newMFASCModel(w)
	var issued []string
	o := w.call(t, m, decodeMFASC(w, mfaSCProg([7]byte{0, 0, 8, 0, 4, 0, 0}))[0], &issued)
	require.False(t, o.changed)
	require.False(t, o.resp.status >= 200 && o.resp.status < 300, "%d %s", o.resp.status, o.resp.body)
}

// TestMFAStateChange_VerifyAfterDisableIs401 is the regression test for #5651 (formerly the
// known entry mfa-verify-after-disable-503): a challenge issued for an account whose MFA has
// since been disabled is answered with the same 401 "Code not accepted." as every other
// refusal, not a 503 retry on a healthy store.
func TestMFAStateChange_VerifyAfterDisableIs401(t *testing.T) {
	w := newMFASCWorld(t)
	w.reset(t)
	m := newMFASCModel(w)
	var issued []string
	// disable alice with a current TOTP (ep 0, kind 0, param 4 = offset 0), then verify with her new challenge
	prog := mfaSCProg([7]byte{0, 0, 0, 4, 0, 0, 0}, [7]byte{4, 0, 0, 8, 0, 0, 0})
	ops := decodeMFASC(w, prog)
	o1 := w.call(t, m, ops[0], &issued)
	v := m.check(w, o1, nil)
	require.Equal(t, "", v)
	require.False(t, m.enabled[mfaSCAlice])
	o2 := w.call(t, m, ops[1], &issued)
	require.Equal(t, http.StatusUnauthorized, o2.resp.status, o2.resp.body)
	require.Equal(t, w.refusal, o2.resp, "same answer as an unknown challenge")
	v = m.check(w, o2, nil)
	require.Equal(t, "", v)
}

// TestMFAStateChange_TrailingDataRefused is the regression test for #5649 (formerly the known
// entry mfa-trailing-data): a complete JSON object followed by stray bytes is a 400 and
// changes nothing.
func TestMFAStateChange_TrailingDataRefused(t *testing.T) {
	w := newMFASCWorld(t)
	w.reset(t)
	m := newMFASCModel(w)
	var issued []string
	op := decodeMFASC(w, mfaSCProg([7]byte{0, 0, 0, 4, 0, 5, 0}))[0] // disable alice, current TOTP, mode 5 = trailing bytes
	require.True(t, bytes.HasSuffix(mfaSCBody(op, ""), []byte("x")) || bytes.Contains(mfaSCBody(op, ""), []byte("}x")))
	o := w.call(t, m, op, &issued)
	require.Equal(t, http.StatusBadRequest, o.resp.status, o.resp.body)
	require.False(t, o.changed)
	v := m.check(w, o, nil)
	require.Equal(t, "", v)
}

// TestMFAStateChange_TrailingDataRefusedEveryEndpoint covers the five handlers directly (#5665,
// #5649). Each one gets the body of a request that is VALID and changes state when sent clean
// (the control: 2xx and a different stored state; a body that fails for another reason would
// answer 400 with or without the strict reader and prove nothing), then the same body plus
// trailing bytes: 400 and the stored state byte for byte unchanged. Trailing whitespace is
// still accepted.
//
// Not verified: bodies cut short or malformed inside the first value; the answer text.
func TestMFAStateChange_TrailingDataRefusedEveryEndpoint(t *testing.T) {
	w := newMFASCWorld(t)
	paths := []string{"/api/v1/auth/mfa/disable", "/api/v1/auth/mfa/recovery-codes/regenerate", "/api/v1/auth/mfa/activate", "/api/v1/auth/mfa/stepup", "/api/v1/auth/mfa/verify"}
	// op bytes as in TestMFAStateChange_Control: ep, actor, kind, param(4 = offset 0), pwKind, mode, flags
	progs := [][7]byte{
		{0, 0, 0, 4, 0, 0, 0}, // disable alice with a current TOTP
		{1, 0, 0, 4, 0, 0, 0}, // regenerate with a TOTP
		{2, 3, 2, 4, 3, 0, 0}, // activate carol with her password and the pending code
		{3, 0, 0, 4, 0, 0, 0}, // step-up with a TOTP
		{4, 0, 0, 4, 0, 0, 0}, // verify with alice's challenge and a TOTP
	}
	send := func(t *testing.T, ep int, tail string) (int, string, mfaSCState, mfaSCState) {
		t.Helper()
		w.reset(t)
		op := decodeMFASC(w, mfaSCProg(progs[ep]))[0]
		require.Equal(t, ep, op.ep)
		challenge := ""
		if ep == 4 {
			var err error
			challenge, err = w.core.CreateMFAChallenge(context.Background(), mfaSCAlice)
			require.NoError(t, err)
		}
		body := append(mfaSCBody(op, challenge), tail...)
		rq := httptest.NewRequest(http.MethodPost, paths[ep], bytes.NewReader(body))
		rq.RemoteAddr = w.nextIP()
		if ep != 4 {
			rq = withUserContext(rq, op.actor)
		}
		before := w.state(t)
		rec := httptest.NewRecorder()
		switch ep {
		case 0:
			w.h.DisableMFA(rec, rq)
		case 1:
			w.h.RegenerateRecoveryCodes(rec, rq)
		case 2:
			w.h.ActivateMFA(rec, rq)
		case 3:
			w.h.MFAStepUp(rec, rq)
		default:
			w.h.VerifyMFA(rec, rq)
		}
		httpx.DrainBackgroundGoroutines()
		return rec.Code, rec.Body.String(), before, w.state(t)
	}
	for ep, path := range paths {
		for _, clean := range []string{"", " \n\t"} {
			code, body, before, after := send(t, ep, clean)
			require.True(t, code >= 200 && code < 300, "control %s tail %q: %d %s", path, clean, code, body)
			require.NotEqual(t, before, after, "control %s tail %q: the clean request must change state", path, clean)
		}
		for _, tail := range []string{"x", "{}", " {", "\x00"} {
			code, body, before, after := send(t, ep, tail)
			require.Equal(t, http.StatusBadRequest, code, "%s tail %q: %s", path, tail, body)
			require.Equal(t, before, after, "%s tail %q: a refused body changed state", path, tail)
		}
	}
}

// TestMFAStateChange_RecoveryUnicodeFoldRefused is the regression test for #5650 (formerly the
// known entry mfa-recovery-unicode-fold): U+017F (long s) typed for "S" is not the stored code.
func TestMFAStateChange_RecoveryUnicodeFoldRefused(t *testing.T) {
	w := newMFASCWorld(t)
	w.reset(t)
	m := newMFASCModel(w)
	hash := sha256.Sum256([]byte("ABCDESFGHJ"))
	require.NoError(t, w.db.Exec("UPDATE mfa_recovery_codes SET code_hash = ? WHERE id = (SELECT MIN(id) FROM mfa_recovery_codes WHERE user_id = ?)",
		hex.EncodeToString(hash[:]), mfaSCAlice).Error)
	m.recov[mfaSCAlice] = map[string]bool{"ABCDESFGHJ": true}
	op := decodeMFASC(w, mfaSCProg([7]byte{0, 0, 8, 0, 0, 0, 0}))[0]
	op.code = "ABCDE\u017fFGHJ"
	var issued []string
	o := w.call(t, m, op, &issued)
	require.GreaterOrEqual(t, o.resp.status, 400, "the Unicode fold of S must not verify: %s", o.resp.body)
	require.False(t, o.changed)
	v := m.check(w, o, nil)
	require.Equal(t, "", v)
	// the exact stored code still verifies
	op.code = "ABCDESFGHJ"
	o = w.call(t, m, op, &issued)
	require.Equal(t, http.StatusOK, o.resp.status, o.resp.body)
}

// mfaSCMutants are test-only wrappers around the handler call, each breaking ONE property
// the oracle claims to guard. They live only in this file.
var mfaSCMutants = []struct {
	name string
	want string // violation prefix the oracle must name
	prog []byte
	wrap func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request))
}{
	{"unauthenticated request is treated as alice", "M1/", mfaSCProg([7]byte{0, 1, 0, 4, 0, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			if ep <= 3 && middlewareUser(rq) == nil {
				rq = withUserContext(rq, mfaSCAlice)
			}
			do(rq)
		}},
	{"request acts as alice whoever is authenticated", "M1/", mfaSCProg([7]byte{0, 2, 0, 4, 0, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			if ep <= 3 {
				rq = withUserContext(rq, mfaSCAlice)
			}
			do(rq)
		}},
	{"password alone is enough (a reauth grant always exists)", "M1/", mfaSCProg([7]byte{0, 0, 8, 0, 1, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			_ = w.db.Create(&models.MFAStepUpGrant{UserID: mfaSCAlice, Purpose: models.MFAStepUpPurposeReauth, ExpiresAt: w.at.Add(time.Hour)}).Error
			do(rq)
		}},
	{"TOTP replay protection is off", "M1/", mfaSCProg([7]byte{3, 0, 0, 4, 0, 0, 0}, [7]byte{3, 0, 0, 4, 0, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			_ = w.db.Exec("UPDATE mfa_secrets SET last_used_step = NULL").Error
			do(rq)
		}},
	{"a recovery code is never marked used", "M1/", mfaSCProg([7]byte{3, 0, 4, 0, 0, 0, 0}, [7]byte{3, 0, 4, 0, 0, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			_ = w.db.Exec("UPDATE mfa_recovery_codes SET used_at = NULL").Error
			do(rq)
		}},
	{"the TOTP window is two steps wide on the late side", "M1/", mfaSCProg([7]byte{3, 0, 0, 7, 0, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			real := w.at
			w.at = real.Add(2 * mfaSCPeriod * time.Second)
			do(rq)
			w.at = real
		}},
	{"a login challenge is reusable", "M1/", mfaSCProg([7]byte{4, 0, 0, 4, 0, 0, 0}, [7]byte{4, 4, 0, 5, 0, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			_ = w.db.Exec("UPDATE mfa_challenges SET used_at = NULL").Error
			do(rq)
		}},
	// activate on an enrolled account, re-authenticated by a current TOTP: the real wiring
	// refuses it with nothing written; the mutant also adds a recovery code (the old set stays)
	{"activate on an enrolled account adds a recovery-code set", "M1/changed-without-proof", mfaSCProg([7]byte{2, 0, 0, 4, 5, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			if ep == 2 {
				_ = w.db.Create(&models.MFARecoveryCode{UserID: mfaSCAlice, CodeHash: "mutant-extra-set"}).Error
			}
			do(rq)
		}},
	// activate on an enrolled account with a wrong password: the mutant lets the handler see a
	// current TOTP instead, i.e. the re-authentication is skipped, and the answer says so
	{"activate on an enrolled account skips the re-authentication", "M1/reauth-skipped", mfaSCProg([7]byte{2, 0, 0, 4, 4, 0, 0}),
		func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
			if ep == 2 {
				live := mfaRefHOTP(w.keys[mfaSCAlice], uint64(w.at.Unix()/mfaSCPeriod))
				rq.Body = io.NopCloser(strings.NewReader(`{"code":"000000","password":"` + live + `"}`))
			}
			do(rq)
		}},
}

func middlewareUser(rq *http.Request) *middleware.UserContext {
	return middleware.GetUserFromContext(rq.Context())
}

// TestMFAStateChange_RedProof: each mutant is caught by the named oracle on a directed
// program, and the real wiring is silent on the same program.
func TestMFAStateChange_RedProof(t *testing.T) {
	for _, mu := range mfaSCMutants {
		w := newMFASCWorld(t)
		w.wrap = mu.wrap
		viol, detail := w.runProgram(t, mu.prog)
		require.True(t, strings.HasPrefix(viol, mu.want), "mutant %q: got %q (%s)", mu.name, viol, detail)
		t.Logf("RED %-62s -> %s", mu.name, viol)
		w.wrap = nil
		viol, detail = w.runProgram(t, mu.prog)
		require.Equal(t, "", viol, "real wiring, program of mutant %q: %s", mu.name, detail)
	}
}

// TestMFAStateChange_RedProofRepairedBody: a wrapper that repairs a cut-short body (appends the
// closing quote/brace) lets a valid code in a truncated body apply; the strict reading calls
// that M1. Found by scanning the cut points of mode 4 so the proof does not hang on one offset.
func TestMFAStateChange_RedProofRepairedBody(t *testing.T) {
	repair := func(w *mfaSCWorld, ep int, rq *http.Request, do func(*http.Request)) {
		raw, _ := io.ReadAll(rq.Body)
		for _, suf := range []string{"", "}", "\"}", "\"\"}"} {
			if json.Valid(append(append([]byte(nil), raw...), suf...)) {
				raw = append(raw, suf...)
				break
			}
		}
		rq.Body = io.NopCloser(bytes.NewReader(raw))
		do(rq)
	}
	hit := false
	for cut := 0; cut < 120 && !hit; cut++ {
		prog := mfaSCProg([7]byte{0, 0, 0, 4, 1, 4, byte(cut) &^ 1}) // TOTP + password, mode 4 (cut), no grant bit
		w := newMFASCWorld(t)
		w.wrap = repair
		viol, _ := w.runProgram(t, prog)
		if strings.HasPrefix(viol, "M1/") {
			hit = true
			w.wrap = nil
			viol, detail := w.runProgram(t, prog)
			require.Equal(t, "", viol, "real wiring, cut %d: %s", cut, detail)
		}
	}
	require.True(t, hit, "no cut point produced a repaired valid body: the strict-body oracle was not exercised")
}

// TestMFAStateChange_OracleSelftest: the answer-side oracles (L1, L2) on fabricated outcomes.
func TestMFAStateChange_OracleSelftest(t *testing.T) {
	w := newMFASCWorld(t)
	w.reset(t)
	m := newMFASCModel(w)
	op := mfaSCOp{ep: 4, challKin: 3}
	rd := mfaSCRead([]byte(`{"mfa_challenge":"x","code":"1"}`))
	mk := func(r mfaSCResp) mfaSCOutcome {
		return mfaSCOutcome{op: op, rd: rd, resp: r}
	}
	v := m.check(w, mk(w.refusal), nil)
	require.Equal(t, "", v, "control: the reference refusal is not a violation")
	v = m.check(w, mk(mfaSCResp{http.StatusUnauthorized, `{"message":"invalid or expired challenge"}`}), nil)
	require.True(t, strings.HasPrefix(v, "L1/"), v)
	v = m.check(w, mk(mfaSCResp{http.StatusBadRequest, `{"message":"account is not active"}`}), nil)
	require.True(t, strings.HasPrefix(v, "L1/"), v)
	op2 := mfaSCOp{ep: 0, actor: mfaSCAlice}
	leak := mfaSCOutcome{op: op2, rd: mfaSCRead([]byte(`{}`)), resp: mfaSCResp{http.StatusBadRequest, "bad " + w.b32[mfaSCAlice]}}
	v = m.check(w, leak, w.seededMaterial())
	require.True(t, strings.HasPrefix(v, "L2/"), v)
	leak.resp.body = "invalid code or password"
	v = m.check(w, leak, w.seededMaterial())
	require.Equal(t, "", v)
}
