package core

// jwt_constraint_table_test.go — single-constraint-violation generator driven by
// the versioned constraint table docs/fuzzing/constraints/jwt-oidc-idtoken.tsv.
//
// Each case builds a fully valid token (signed with the harness's own trusted
// key, every claim inside its accepted range), then violates EXACTLY ONE table
// row. The valid baseline is itself fuzzed (alg/key, aud shape incl. multi-aud
// with a correct azp, exp/iat/nbf anywhere in their accepted ranges, the exact
// accept boundaries included), and time rows take a fuzzed magnitude (seconds
// past the boundary, 0 = the boundary itself). Near-miss rows (iss, aud, azp,
// nonce) cycle through variants that only a normalising comparison would let
// through (trailing slash, case, prefix).
//
// Oracle, for both verifiers (KeyorixCore.verifyIDToken = SSO login id_token,
// OIDCVerifier.VerifyWithExpiry = machine federation):
//   - zero rows violated  => must accept, with the identity the token names
//     (guards against a harness that rejects everything);
//   - one "enforced" row  => must reject ("CONSTRAINT TABLE BYPASS");
//   - one "not enforced" row => must accept (pins the table: if keyorix starts
//     rejecting it, the row's status is stale and the TSV must be updated).
// The rejection reason is never asserted (error texts are sanitised, #1935);
// it is only logged.
//
// What this does NOT cover: JWKS fetching/parsing (the resolver is static —
// see the jwks_* fuzzers in internal/oidcverify), the SSO state/PKCE/code
// exchange around verifyIDToken (sso_token_endpoint_fuzz_test.go), and SAML.
//
// TestJWTConstraintTableMatchesTSV keeps the TSV and the mutators below in
// lockstep; TestJWTConstraintTable replays every row, variant and a fixed set
// of magnitudes and baselines deterministically; FuzzJWTConstraintTable fuzzes
// the same space and carries one seed per (row, verifier, variant).

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

const ctTablePath = "../../docs/fuzzing/constraints/jwt-oidc-idtoken.tsv"

const (
	ctIssuer      = "https://idp.example.test"
	ctIssuerB     = "https://idp-b.example.test" // second trusted federation issuer
	ctOtherIssuer = "https://other.example.test" // known to the resolver only, never trusted
	ctClientID    = "keyorix-client"
	ctAudB        = "keyorix-b" // issuer B's only audience
	ctAudOther    = "other-aud" // allowlisted nowhere
	ctNonce       = "n-0S6_WzA2Mj"
	ctKidRSA      = "kid-rsa"
	ctKidEC       = "kid-ec"
	ctKidOther    = "kid-other"
)

// ctNow is the frozen verification instant (whole seconds, so NumericDate
// truncation never moves a boundary).
var ctNow = time.Unix(1_900_000_000, 0).UTC()

type ctStatus string

const (
	ctEnforced    ctStatus = "enforced"
	ctNotEnforced ctStatus = "not enforced"
	ctUnknown     ctStatus = "unknown"
	ctNA          ctStatus = "n/a"
)

type ctVerifier int

const (
	ctSSO ctVerifier = iota
	ctFed
)

func (v ctVerifier) String() string {
	if v == ctSSO {
		return "sso"
	}
	return "federation"
}

type ctRow struct {
	id     string
	status [2]ctStatus // indexed by ctVerifier
}

func loadConstraintTable(tb testing.TB) []ctRow {
	tb.Helper()
	fh, err := os.Open(ctTablePath)
	if err != nil {
		tb.Fatalf("open constraint table: %v", err)
	}
	defer func() { _ = fh.Close() }()
	var rows []ctRow
	seen := map[string]bool{}
	header := true
	sc := bufio.NewScanner(fh)
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		cols := strings.Split(text, "\t")
		if len(cols) != 8 {
			tb.Fatalf("%s:%d: %d columns, want 8", ctTablePath, line, len(cols))
		}
		if header {
			want := "id constraint spec_source violation expected status_sso status_federation notes"
			if got := strings.Join(cols, " "); got != want {
				tb.Fatalf("%s:%d: header %q, want %q", ctTablePath, line, got, want)
			}
			header = false
			continue
		}
		r := ctRow{id: cols[0], status: [2]ctStatus{ctStatus(cols[5]), ctStatus(cols[6])}}
		if seen[r.id] {
			tb.Fatalf("%s:%d: duplicate id %s", ctTablePath, line, r.id)
		}
		seen[r.id] = true
		if cols[4] != "reject" {
			tb.Fatalf("%s:%d: %s expected %q, want reject", ctTablePath, line, r.id, cols[4])
		}
		for _, s := range r.status {
			switch s {
			case ctEnforced, ctNotEnforced, ctUnknown, ctNA:
			default:
				tb.Fatalf("%s:%d: %s has status %q", ctTablePath, line, r.id, s)
			}
		}
		rows = append(rows, r)
	}
	if err := sc.Err(); err != nil {
		tb.Fatalf("read constraint table: %v", err)
	}
	if len(rows) == 0 {
		tb.Fatalf("%s has no rows", ctTablePath)
	}
	return rows
}

// ctResolver resolves (issuer, kid) exactly; a kid registered under another
// issuer does not resolve.
type ctResolver map[string]map[string]any

func (r ctResolver) Key(_ context.Context, issuer, kid string) (any, error) {
	if k, ok := r[issuer][kid]; ok {
		return k, nil
	}
	return nil, errTestNoKey
}

type ctFixture struct {
	rsaKey      *rsa.PrivateKey   // kid-rsa at ctIssuer and ctIssuerB
	ecKey       *ecdsa.PrivateKey // kid-ec at ctIssuer and ctIssuerB
	otherKey    *rsa.PrivateKey   // kid-other at ctOtherIssuer only
	foreignKey  *rsa.PrivateKey   // registered nowhere
	attackerEC  *ecdsa.PrivateKey // registered nowhere
	edKey       ed25519.PrivateKey
	core        *KeyorixCore
	provider    *SSOProvider
	fed         *OIDCVerifier
	maxTokenAge time.Duration
}

func newCTFixture(tb testing.TB) *ctFixture {
	tb.Helper()
	rsaKey := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			tb.Fatal(err)
		}
		return k
	}
	ecKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			tb.Fatal(err)
		}
		return k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	f := &ctFixture{rsaKey: rsaKey(), ecKey: ecKey(), otherKey: rsaKey(), foreignKey: rsaKey(), attackerEC: ecKey(), edKey: ed}
	trusted := map[string]any{ctKidRSA: &f.rsaKey.PublicKey, ctKidEC: &f.ecKey.PublicKey}
	res := ctResolver{
		ctIssuer:      trusted,
		ctIssuerB:     trusted,
		ctOtherIssuer: {ctKidOther: &f.otherKey.PublicKey},
	}
	f.core = &KeyorixCore{now: time.Now, ssoJWKS: res}
	f.provider = &SSOProvider{Name: "conset", Issuer: ctIssuer, ClientID: ctClientID}
	f.fed, err = NewOIDCVerifier([]OIDCTrustedIssuer{
		{Issuer: ctIssuer, Audiences: []string{ctClientID}},
		{Issuer: ctIssuerB, Audiences: []string{ctAudB}},
	}, res)
	if err != nil {
		tb.Fatal(err)
	}
	f.maxTokenAge = defaultOIDCMaxTokenAge
	return f
}

// ctToken is one token under construction.
type ctToken struct {
	method        jwt.SigningMethod
	key           any
	kid           string
	noKid         bool
	header        map[string]any
	claims        jwt.MapClaims
	post          func(raw string) string
	expectedNonce string
}

func ctLeeway(v ctVerifier) int64 {
	if v == ctSSO {
		return int64(ssoClockSkew / time.Second)
	}
	return int64(oidcClockSkew / time.Second)
}

// splitmix64 spreads one fuzzed word into independent draws.
func splitmix64(x *uint64) uint64 {
	*x += 0x9e3779b97f4a7c15
	z := *x
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// baseline builds a token violating no row. sel picks the shape:
// bits 0-1 alg/key, bits 2-3 aud shape, bit 4 nbf present, bit 5 exact accept
// boundaries (bit 6 then picks the far-past or the future iat boundary), the
// rest seeds the in-range draws.
func (f *ctFixture) baseline(v ctVerifier, sel uint64, sub string) *ctToken {
	now := ctNow.Unix()
	lw := ctLeeway(v)
	maxAge := int64(f.maxTokenAge / time.Second)
	tok := &ctToken{kid: ctKidRSA, key: f.rsaKey, header: map[string]any{}, expectedNonce: ctNonce}
	switch sel & 3 {
	case 0:
		tok.method = jwt.SigningMethodRS256
	case 1:
		tok.method = jwt.SigningMethodPS256
	case 2:
		tok.method, tok.key, tok.kid = jwt.SigningMethodES256, f.ecKey, ctKidEC
	case 3:
		tok.method = jwt.SigningMethodRS512
	}
	claims := jwt.MapClaims{"iss": ctIssuer, "sub": sub, "nonce": ctNonce}
	switch (sel >> 2) & 3 {
	case 0:
		claims["aud"] = ctClientID
	case 1:
		claims["aud"] = []string{ctClientID}
	case 2:
		claims["aud"], claims["azp"] = []string{ctClientID, ctAudOther}, ctClientID
	case 3:
		claims["aud"], claims["azp"] = []string{ctAudOther, ctClientID}, ctClientID
	}
	// Accepted ranges (golang-jwt v5 with leeway lw, plus the federation max age):
	// exp >= now-lw+1, nbf <= now+lw, now-maxAge-lw <= iat <= now+lw.
	var exp, iat, nbf int64
	if (sel>>5)&1 == 1 {
		exp, nbf = now-lw+1, now+lw
		if (sel>>6)&1 == 1 {
			iat = now - maxAge - lw
		} else {
			iat = now + lw
		}
	} else {
		r := sel >> 7
		exp = now - lw + 1 + int64(splitmix64(&r)%uint64(2*365*24*3600))
		iat = now + lw - int64(splitmix64(&r)%uint64(maxAge+2*lw+1))
		nbf = now + lw - int64(splitmix64(&r)%uint64(365*24*3600))
	}
	claims["exp"], claims["iat"] = exp, iat
	if (sel>>4)&1 == 1 {
		claims["nbf"] = nbf
	}
	tok.claims = claims
	return tok
}

func (f *ctFixture) sign(tb testing.TB, tok *ctToken) string {
	tb.Helper()
	t := jwt.NewWithClaims(tok.method, tok.claims)
	if !tok.noKid {
		t.Header["kid"] = tok.kid
	}
	for k, v := range tok.header {
		t.Header[k] = v
	}
	raw, err := t.SignedString(tok.key)
	if err != nil {
		tb.Fatalf("sign: %v", err)
	}
	if tok.post != nil {
		raw = tok.post(raw)
	}
	return raw
}

// verify runs one verifier at the frozen clock and returns the identity.
func (f *ctFixture) verify(tb testing.TB, v ctVerifier, tok *ctToken, raw string) (iss, sub string, err error) {
	tb.Helper()
	fuzzutil.Guard(tb.Fatalf, "JWT constraint table verify", func() {
		if v == ctSSO {
			f.core.SetClockForTesting(func() time.Time { return ctNow })
			iss = ctIssuer
			sub, _, _, _, err = f.core.verifyIDToken(context.Background(), f.provider, tok.expectedNonce, raw)
		} else {
			f.fed.SetClockForTesting(func() time.Time { return ctNow })
			iss, sub, _, err = f.fed.VerifyWithExpiry(context.Background(), raw)
		}
	})
	return iss, sub, err
}

// ctMutator violates exactly one row. variants is the number of near-miss
// forms; apply gets variant in [0, variants) and the fuzzed magnitude.
type ctMutator struct {
	variants int
	apply    func(f *ctFixture, v ctVerifier, tok *ctToken, variant int, mag uint32)
}

func ctSetClaim(key string, vals ...any) ctMutator {
	return ctMutator{variants: len(vals), apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		tok.claims[key] = vals[variant]
	}}
}

func ctDelete(keys ...string) ctMutator {
	return ctMutator{variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		for _, k := range keys {
			delete(tok.claims, k)
		}
	}}
}

// ctRSA resets the token to RS256 with the given key and kid (rows about the
// signature/key must not inherit the fuzzed baseline alg).
func ctRSA(tok *ctToken, key any, kid string) {
	tok.method, tok.key, tok.kid = jwt.SigningMethodRS256, key, kid
}

// ctTamperPayload changes sub after signing, keeping the signature.
func ctTamperPayload(raw string) string {
	parts := strings.Split(raw, ".")
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return raw + "x"
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return raw + "x"
	}
	m["sub"] = fmt.Sprint(m["sub"]) + "-tampered"
	out, err := json.Marshal(m)
	if err != nil {
		return raw + "x"
	}
	parts[1] = base64.RawURLEncoding.EncodeToString(out)
	return strings.Join(parts, ".")
}

var ctMutators = map[string]ctMutator{
	"SIG-TAMPER": {variants: 1, apply: func(f *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		tok.post = ctTamperPayload
	}},
	"SIG-FOREIGN-KEY": {variants: 1, apply: func(f *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		ctRSA(tok, f.foreignKey, ctKidRSA)
	}},
	"SIG-STRIPPED": {variants: 1, apply: func(f *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		ctRSA(tok, f.rsaKey, ctKidRSA)
		tok.post = func(raw string) string { return raw[:strings.LastIndex(raw, ".")+1] }
	}},
	"ALG-NONE": {variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		tok.method, tok.key, tok.kid = jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, ctKidRSA
	}},
	"ALG-HMAC-CONFUSION": {variants: 1, apply: func(f *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		der, err := x509.MarshalPKIXPublicKey(&f.rsaKey.PublicKey)
		if err != nil {
			panic(err)
		}
		tok.method, tok.key, tok.kid = jwt.SigningMethodHS256, der, ctKidRSA
	}},
	"ALG-UNLISTED": {variants: 1, apply: func(f *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		tok.method, tok.key, tok.kid = jwt.SigningMethodEdDSA, f.edKey, ctKidRSA
	}},
	"ALG-KEYTYPE": {variants: 2, apply: func(f *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		if variant == 0 { // ES256 header, kid names the RSA key
			tok.method, tok.key, tok.kid = jwt.SigningMethodES256, f.attackerEC, ctKidRSA
			return
		}
		ctRSA(tok, f.foreignKey, ctKidEC) // RS256 header, kid names the EC key
	}},
	"KID-MISSING": {variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		tok.noKid = true
	}},
	"KID-UNKNOWN": {variants: 3, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		tok.kid = []string{"kid-unknown", strings.ToUpper(tok.kid), tok.kid + " "}[variant]
	}},
	"KID-OTHER-ISSUER": {variants: 1, apply: func(f *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		ctRSA(tok, f.otherKey, ctKidOther)
	}},
	"ISS-MISSING": ctDelete("iss"),
	"ISS-WRONG": ctSetClaim("iss",
		"https://evil.example.test", ctIssuer+"/", "https://IDP.example.test", "http://idp.example.test",
		ctIssuer+"/x", " "+ctIssuer),
	"AUD-MISSING": ctDelete("aud", "azp"),
	"AUD-WRONG": {variants: 6, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		delete(tok.claims, "azp")
		tok.claims["aud"] = []string{ctAudOther, ctClientID + "x", "x" + ctClientID, strings.ToUpper(ctClientID), "", ctClientID + " "}[variant]
	}},
	"AUD-ARRAY-NO-MATCH": {variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		// azp names the client: azp must never stand in for aud.
		tok.claims["aud"], tok.claims["azp"] = []string{ctClientID + "x", strings.ToUpper(ctClientID)}, ctClientID
	}},
	"AUD-OTHER-ISSUER": {variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		delete(tok.claims, "azp")
		tok.claims["iss"], tok.claims["aud"] = ctIssuerB, ctClientID
	}},
	"AZP-MISSING-MULTI-AUD": {variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		delete(tok.claims, "azp")
		tok.claims["aud"] = []string{ctClientID, ctAudOther}
	}},
	"AZP-WRONG-MULTI-AUD": {variants: 4, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		tok.claims["aud"] = []string{ctClientID, ctAudOther}
		tok.claims["azp"] = []string{ctAudOther, ctClientID + "x", strings.ToUpper(ctClientID), ctAudB}[variant]
	}},
	"AZP-WRONG-SINGLE-AUD": {variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		tok.claims["aud"], tok.claims["azp"] = ctClientID, ctAudOther
	}},
	"EXP-MISSING": ctDelete("exp"),
	"EXP-PAST": {variants: 1, apply: func(_ *ctFixture, v ctVerifier, tok *ctToken, _ int, mag uint32) {
		tok.claims["exp"] = ctNow.Unix() - ctLeeway(v) - int64(mag)
	}},
	"EXP-NOT-NUMBER": {variants: 1, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, _ int, _ uint32) {
		tok.claims["exp"] = strconv.FormatInt(tok.claims["exp"].(int64), 10)
	}},
	"NBF-FUTURE": {variants: 1, apply: func(_ *ctFixture, v ctVerifier, tok *ctToken, _ int, mag uint32) {
		tok.claims["nbf"] = ctNow.Unix() + ctLeeway(v) + 1 + int64(mag)
	}},
	"IAT-FUTURE": {variants: 1, apply: func(_ *ctFixture, v ctVerifier, tok *ctToken, _ int, mag uint32) {
		tok.claims["iat"] = ctNow.Unix() + ctLeeway(v) + 1 + int64(mag)
	}},
	"IAT-MISSING": ctDelete("iat"),
	"IAT-MAX-AGE": {variants: 1, apply: func(f *ctFixture, v ctVerifier, tok *ctToken, _ int, mag uint32) {
		tok.claims["iat"] = ctNow.Unix() - int64(f.maxTokenAge/time.Second) - ctLeeway(v) - 1 - int64(mag)
	}},
	"SUB-EMPTY":     ctSetClaim("sub", "", "   ", "\t"),
	"SUB-MISSING":   ctDelete("sub"),
	"NONCE-MISSING": ctDelete("nonce"),
	"NONCE-MISMATCH": ctSetClaim("nonce",
		"other-nonce", ctNonce[:len(ctNonce)-1], ctNonce+"x", strings.ToUpper(ctNonce), ctNonce+" "),
	"NONCE-EXPECTED-EMPTY": {variants: 2, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		tok.expectedNonce = ""
		if variant == 0 {
			delete(tok.claims, "nonce")
		} else {
			tok.claims["nonce"] = ""
		}
	}},
	"CRIT-PRESENT": {variants: 3, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		tok.header["crit"] = [][]string{{"exp"}, {}, {"b64"}}[variant]
	}},
	"TYP-WRONG": {variants: 2, apply: func(_ *ctFixture, _ ctVerifier, tok *ctToken, variant int, _ uint32) {
		tok.header["typ"] = []string{"at+jwt", "secevent+jwt"}[variant]
	}},
	"AT-HASH-WRONG": ctSetClaim("at_hash", "77QmUPtjPfzWtF2AnpK9RQ"),
}

// ctCase is one (row, verifier) pair; row "" is the zero-violation baseline.
type ctCase struct {
	row    string
	v      ctVerifier
	status ctStatus
}

func ctCases(rows []ctRow) []ctCase {
	cases := []ctCase{{v: ctSSO}, {v: ctFed}}
	for _, r := range rows {
		for _, v := range []ctVerifier{ctSSO, ctFed} {
			if r.status[v] != ctNA {
				cases = append(cases, ctCase{row: r.id, v: v, status: r.status[v]})
			}
		}
	}
	return cases
}

func ctVariants(c ctCase) int {
	if c.row == "" {
		return 1
	}
	return ctMutators[c.row].variants
}

// runCTCase builds, verifies and judges one token. It reports through tb and
// returns false on an oracle failure.
func runCTCase(tb testing.TB, f *ctFixture, c ctCase, variant int, mag uint32, sel uint64, sub string) bool {
	tb.Helper()
	if strings.TrimSpace(sub) == "" {
		sub = "user|fuzz" // a blank subject would be a second, unintended violation
	}
	tok := f.baseline(c.v, sel, sub)
	if c.row != "" {
		m := ctMutators[c.row]
		m.apply(f, c.v, tok, variant%m.variants, mag)
	}
	raw := f.sign(tb, tok)
	iss, gotSub, err := f.verify(tb, c.v, tok, raw)
	where := fmt.Sprintf("row=%s verifier=%s variant=%d mag=%d sel=%#x", c.row, c.v, variant, mag, sel)
	if c.row == "" {
		c.status = "" // baseline
	}
	switch {
	case c.row == "":
		if err != nil {
			tb.Errorf("HARNESS REJECTS VALID TOKEN: zero rows violated but rejected (%s): %v", where, err)
			return false
		}
		if want := jsonRoundTripString(sub); iss != ctIssuer || gotSub != want {
			tb.Errorf("valid token accepted with the wrong identity (%s): iss=%q sub=%q, want %q %q", where, iss, gotSub, ctIssuer, want)
			return false
		}
	case c.status == ctEnforced && err == nil:
		tb.Errorf("CONSTRAINT TABLE BYPASS: enforced row accepted (%s) iss=%q sub=%q — candidate finding, see %s", where, iss, gotSub, ctTablePath)
		return false
	case c.status == ctNotEnforced && err != nil:
		tb.Errorf("CONSTRAINT TABLE STALE: row is 'not enforced' but was rejected (%s): %v — update %s", where, err, ctTablePath)
		return false
	case c.status == ctUnknown:
		tb.Logf("unknown row %s: err=%v", where, err)
	}
	if testing.Verbose() && err != nil {
		tb.Logf("rejected as expected (%s): %v", where, err) // reason is informational only (#1935)
	}
	return true
}

func TestJWTConstraintTableMatchesTSV(t *testing.T) {
	rows := loadConstraintTable(t)
	inTable := map[string]bool{}
	for _, r := range rows {
		inTable[r.id] = true
		m, ok := ctMutators[r.id]
		if !ok {
			t.Errorf("row %s has no mutator in %s", r.id, "jwt_constraint_table_test.go")
			continue
		}
		if m.variants < 1 {
			t.Errorf("row %s mutator has %d variants", r.id, m.variants)
		}
		if r.status[ctSSO] == ctNA && r.status[ctFed] == ctNA {
			t.Errorf("row %s is n/a for both verifiers", r.id)
		}
		if r.status[ctSSO] == ctUnknown || r.status[ctFed] == ctUnknown {
			t.Logf("row %s still has an unknown status", r.id)
		}
	}
	for id := range ctMutators {
		if !inTable[id] {
			t.Errorf("mutator %s has no row in %s", id, ctTablePath)
		}
	}
}

// ctTableSels are the deterministic baselines: every alg x aud shape, nbf on
// and off, both exact-boundary forms and in-range draws.
func ctTableSels() []uint64 {
	var sels []uint64
	for shape := range uint64(16) {
		sels = append(sels, shape, shape|1<<4|1<<5, shape|1<<4|1<<5|1<<6, shape|1<<4|0xC0FFEE<<7)
	}
	return sels
}

func TestJWTConstraintTable(t *testing.T) {
	f := newCTFixture(t)
	cases := ctCases(loadConstraintTable(t))
	sels := ctTableSels()
	mags := []uint32{0, 1, 3599, 1 << 31, math.MaxUint32}
	for _, c := range cases {
		name := c.v.String() + "/" + c.row
		if c.row == "" {
			name = c.v.String() + "/NONE"
		}
		t.Run(name, func(t *testing.T) {
			if c.row == "" {
				for _, sel := range sels {
					runCTCase(t, f, c, 0, 0, sel, "user|table")
				}
				return
			}
			for variant := range ctVariants(c) {
				for i, mag := range mags {
					// Every magnitude against one baseline, plus each baseline shape once.
					runCTCase(t, f, c, variant, mag, sels[(i*7+variant)%len(sels)], "user|table")
				}
			}
			for _, sel := range sels {
				runCTCase(t, f, c, 0, 0, sel, "user|table")
			}
		})
	}
}

func FuzzJWTConstraintTable(f *testing.F) {
	fx := newCTFixture(f)
	cases := ctCases(loadConstraintTable(f))
	for i, c := range cases {
		for variant := range ctVariants(c) {
			f.Add(uint16(i), uint8(variant), uint32(0), uint64(0), "user|seed")
		}
	}
	f.Fuzz(func(t *testing.T, caseSel uint16, variant uint8, mag uint32, sel uint64, sub string) {
		c := cases[int(caseSel)%len(cases)]
		if !runCTCase(t, fx, c, int(variant), mag, sel, sub) {
			t.FailNow()
		}
	})
}
