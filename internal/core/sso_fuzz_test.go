package core

import (
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// FuzzVerifyIDToken fuzzes KeyorixCore.verifyIDToken, the interactive-SSO login
// path: the id_token an external IdP returns is validated here on every SSO
// sign-in. It is the browser-facing sibling of OIDCVerifier.Verify (machine
// federation), so it gets the same treatment — assert no panic, result-shape
// consistency, and the signature-bypass rejection invariant.
func FuzzVerifyIDToken(f *testing.F) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	p := &SSOProvider{Name: "okta", Issuer: "https://idp.test", ClientID: "client-1"}
	c := &KeyorixCore{
		now:          time.Now,
		ssoJWKS:      staticResolver{kid: "kid-1", key: &key.PublicKey},
		ssoProviders: map[string]*SSOProvider{"okta": p},
	}
	const nonce = "N1"

	// trustedKeySigned records every token signed with the trusted key. The fuzzer
	// never holds that private key, so it is the sound set of tokens that may
	// legitimately verify (see the rejection invariant below).
	trustedKeySigned := map[string]bool{}
	// mustReject records the exact tokens this harness signed with the trusted key
	// but with one claim or header made invalid: signed correctly, so only the claim
	// checks stand between them and a login.
	mustReject := map[string]string{}
	sign := func(signKey *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, serr := tok.SignedString(signKey)
		if serr != nil {
			f.Fatal(serr)
		}
		if signKey == key {
			trustedKeySigned[s] = true
		}
		return s
	}
	base := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss": "https://idp.test", "aud": "client-1", "sub": "okta|123",
			"email": "ada@x.io", "nonce": nonce,
			"exp": time.Now().Add(time.Hour).Unix(),
		}
	}

	// --- Seed corpus (mirrors TestVerifyIDToken's cases) ----------------------
	f.Add("")
	valid := sign(key, "kid-1", base())
	f.Add(valid)
	f.Add(valid[:len(valid)-5]) // truncated
	f.Add(valid[5:])            // front cut off
	f.Add(valid + "x")          // trailing garbage

	wrongNonce := base()
	wrongNonce["nonce"] = "N2"
	mustReject[sign(key, "kid-1", wrongNonce)] = "wrong nonce"
	f.Add(sign(key, "kid-1", wrongNonce))

	wrongAud := base()
	wrongAud["aud"] = "other-client"
	mustReject[sign(key, "kid-1", wrongAud)] = "wrong audience"
	f.Add(sign(key, "kid-1", wrongAud))

	wrongIss := base()
	wrongIss["iss"] = "https://evil.test"
	mustReject[sign(key, "kid-1", wrongIss)] = "wrong issuer"
	f.Add(sign(key, "kid-1", wrongIss))

	expired := base()
	expired["exp"] = time.Now().Add(-2 * time.Hour).Unix()
	mustReject[sign(key, "kid-1", expired)] = "expired"
	f.Add(sign(key, "kid-1", expired))

	noSub := base()
	delete(noSub, "sub")
	mustReject[sign(key, "kid-1", noSub)] = "no subject"
	f.Add(sign(key, "kid-1", noSub))

	multiAudNoAzp := base()
	multiAudNoAzp["aud"] = []string{"client-1", "other-trusted"}
	mustReject[sign(key, "kid-1", multiAudNoAzp)] = "multiple audiences without azp"
	f.Add(sign(key, "kid-1", multiAudNoAzp)) // multi-aud without azp — must be rejected

	badAzp := base()
	badAzp["aud"] = []string{"client-1", "other-trusted"}
	badAzp["azp"] = "other-trusted"
	mustReject[sign(key, "kid-1", badAzp)] = "azp names another party"
	f.Add(sign(key, "kid-1", badAzp))

	noExp := base()
	delete(noExp, "exp")
	mustReject[sign(key, "kid-1", noExp)] = "no exp claim"
	f.Add(sign(key, "kid-1", noExp))

	blankSub := base()
	blankSub["sub"] = "  "
	mustReject[sign(key, "kid-1", blankSub)] = "blank subject"
	f.Add(sign(key, "kid-1", blankSub))

	futureIat := base()
	futureIat["iat"] = time.Now().Add(2 * time.Hour).Unix()
	mustReject[sign(key, "kid-1", futureIat)] = "iat in the future"
	f.Add(sign(key, "kid-1", futureIat))

	critTok := jwt.NewWithClaims(jwt.SigningMethodRS256, base())
	critTok.Header["kid"] = "kid-1"
	critTok.Header["crit"] = []string{"exp"}
	if cs, cerr := critTok.SignedString(key); cerr == nil {
		trustedKeySigned[cs] = true
		mustReject[cs] = "unknown crit header"
		f.Add(cs)
	}

	f.Add(sign(other, "kid-1", base()))     // untrusted signing key
	f.Add(sign(key, "kid-unknown", base())) // unknown kid

	// HMAC alg confusion — must be rejected (asymmetric only).
	hmacTok := jwt.NewWithClaims(jwt.SigningMethodHS256, base())
	hmacTok.Header["kid"] = "kid-1"
	// Not seeded under fips140=only: crypto/hmac panics on the 6-byte fixture
	// secret there (112-bit minimum). The verifier's method allowlist rejects
	// HS256 before any HMAC, so the seed tests nothing FIPS-specific.
	if !fips140.Enforced() {
		if hs, herr := hmacTok.SignedString([]byte("secret")); herr == nil {
			f.Add(hs)
		}
	}
	// alg:none — must be rejected.
	noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, base())
	noneTok.Header["kid"] = "kid-1"
	if ns, nerr := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType); nerr == nil {
		f.Add(ns)
	}
	f.Add("not.a.jwt")
	f.Add("...")
	f.Add("a.b.c.d")

	f.Fuzz(func(t *testing.T, raw string) {
		sub, _, _, _, verr := c.verifyIDToken(context.Background(), p, nonce, raw)
		if verr != nil {
			if sub != "" {
				t.Fatalf("verifyIDToken returned an error but a non-empty subject: sub=%q err=%v raw=%q", sub, verr, raw)
			}
			return
		}
		if why, bad := mustReject[raw]; bad {
			t.Fatalf("verifyIDToken accepted a correctly signed token that must be rejected (%s): sub=%q", why, sub)
		}
		if raw == valid && sub != "okta|123" {
			t.Fatalf("verifyIDToken returned subject %q for the valid token", sub)
		}
		if sub == "" {
			t.Fatalf("verifyIDToken returned success (nil error) with an empty subject: raw=%q", raw)
		}
		// Rejection invariant (signature-bypass detection). The fuzzer never holds
		// the trusted private key, so the only tokens that may legitimately verify
		// are ones this harness signed with it. A success on any other input means a
		// signature was accepted that we never produced — alg:none, HMAC/alg
		// confusion, a stripped or unchecked signature, or a kid/issuer trick.
		// Claim-level rejections (nonce/aud/iss/exp/azp) are covered by
		// TestVerifyIDToken; trustedKeySigned is the sound superset, so this yields
		// no false positives.
		if !trustedKeySigned[raw] {
			t.Fatalf("SIGNATURE BYPASS: verifyIDToken accepted a token the harness never signed with the trusted key: sub=%q raw=%q", sub, raw)
		}
	})
}
