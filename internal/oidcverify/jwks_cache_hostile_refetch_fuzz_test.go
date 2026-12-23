package oidcverify

// jwks_cache_hostile_refetch_fuzz_test.go: FuzzJWKSCacheHostileRefetch is the
// hostile-backend target for the SECOND JWKS fetch (rules: internal/fuzzutil/
// hostile/RULES.md). FuzzJWKSHostileIdP runs one fetch per program from a cold
// cache, so it never exercises "a valid key is cached, the cache entry expires,
// and the refetch is hostile".
//
// Sequence per input:
//
//  1. prime: one pristine Verify of token A (signed by the legitimate key, kid
//     "k1") fills the resolver cache through the real fetch path (request 1);
//  2. age: the cache entry is moved past jwksCacheTTL but inside jwksStaleGrace
//     and the last-attempt stamp past jwksMinRefetchInterval, directly on the
//     in-package resolver fields (no production change), so the next Key call
//     must refetch and may fall back to the stale entry (oidc_jwks.go Key);
//  3. hostile: the mutation program is forced to Occ=2 (second request onward),
//     so request 1 stays pristine and the refetch is mutated;
//  4. Verify of A again, then Verify of B (attacker-signed, kid "k1").
//
// Oracle (O5 for the cached path), for the second Verify of A:
//
//	It may fail ONLY when the final exchange of the refetch was a complete,
//	redirect-free HTTP 200 whose body the strict decoder reads as (a) lacking
//	key k1, (b) publishing at least one other usable RSA signing key AND (c) not
//	listing kid k1 as a signing key whose entries all fail to parse (#5607: such
//	an entry keeps the cached key; k1 absent, listed with a use other than sig,
//	or rotated to another parseable key retires it). Every other second response
//	(non-200, 3xx, truncated, incomplete encoding, oversized, empty key set, key
//	set in which no key is usable, k1 listed but malformed, transport fault,
//	hang) must leave the cached key in service: the token still verifies.
//	Documents with duplicate member names have no single reading (RULES.md
//	amendment 2) and are exempt.
//
// O6 control: a pristine second fetch of the same set verifies, AND the cache
// entry was actually replaced by that fetch (fetchedAt is recent), so the control
// cannot pass on the stale fallback alone. Every program must also have caused a
// second request to the route (the aging hook works), else HARNESS violation.
// B must never verify (forged identity), as in FuzzJWKSHostileIdP. O1-O4, O7, O8
// come from the harness; the request ceiling is 4 (one priming request plus the
// 3 requests of FuzzJWKSHostileIdP).
//
// NOT asserted (by design):
//   - key rotation correctness (a complete 200 lacking the key legitimately
//     retires it), SSRF/address filtering (see FuzzJWKSTransportEgressParity,
//     FuzzJWKSResolverRebinding; redirect policy is O9 only),
//   - behaviour once the entry is past jwksCacheTTL+jwksStaleGrace (a failed
//     refetch then fails closed; the aging here stays inside the grace window),
//   - the rate-limited path (an unknown kid on a fresh cache), concurrent callers
//     (singleflight), EC keys.
//   - the strict decoder is a deliberate subset (RSA, kid, use, n/e); an
//     RSA key the resolver would accept but the strict decoder does not
//     read would be reported as a lost key, not silently allowed.

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

// strictJWKSUsableKeys counts the keys the strict decoder reads as usable RSA
// signing keys (kty RSA, use absent/""/"sig", non-empty kid, n 2048..8192 bits
// base64url, e odd and >= 3), whatever their kid.
func strictJWKSUsableKeys(body []byte) int {
	var d struct {
		Keys []struct {
			Kty string  `json:"kty"`
			Kid string  `json:"kid"`
			Use *string `json:"use"`
			N   string  `json:"n"`
			E   string  `json:"e"`
		} `json:"keys"`
	}
	if json.Unmarshal(body, &d) != nil {
		return 0
	}
	cnt := 0
	for _, k := range d.Keys {
		if k.Kid == "" || k.Kty != "RSA" || (k.Use != nil && *k.Use != "sig" && *k.Use != "") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		nb := new(big.Int).SetBytes(n).BitLen()
		ev := new(big.Int).SetBytes(e)
		if nb < 2048 || nb > 8192 || !ev.IsInt64() || ev.Int64() < 3 || ev.Int64()%2 == 0 {
			continue
		}
		cnt++
	}
	return cnt
}

// strictJWKSListsUnparsedKid reports whether the strict reading lists kid as a
// signing key (use absent/""/"sig") while none of its entries is usable and no
// entry for kid carries another use: the resolver keeps its cached key then.
func strictJWKSListsUnparsedKid(body []byte, kid string) bool {
	var d struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(body, &d) != nil {
		return false
	}
	listed := false
	for _, raw := range d.Keys {
		var k struct {
			Kid string  `json:"kid"`
			Use *string `json:"use"`
		}
		if json.Unmarshal(raw, &k) != nil || k.Kid != kid {
			continue
		}
		if k.Use != nil && *k.Use != "sig" && *k.Use != "" {
			return false
		}
		if strictJWKSUsableKeys([]byte(`{"keys":[`+string(raw)+`]}`)) > 0 {
			return false
		}
		listed = true
	}
	return listed
}

// jwksNoUsableSeeds searches single and double JSON-op programs whose mutated
// legitimate document is still valid JSON but has no usable key under the strict
// reading (empty set, all keys unparseable). Derived from the mutator itself, so
// a reordered document does not move the seeds (the same reasoning as the sweep
// in FuzzJWKSHostileIdP).
func jwksNoUsableSeeds(valid []byte, limit int) []hostile.Program {
	var out []hostile.Program
	try := func(ops ...hostile.Op) {
		if len(out) >= limit {
			return
		}
		p := hostile.Program{Ops: ops}
		body := p.MutateBody(valid)
		if json.Valid(body) && strictJWKSUsableKeys(body) == 0 {
			out = append(out, p)
		}
	}
	for code := range byte(15) {
		for a := range byte(20) {
			for b := range byte(4) {
				try(hostile.Op{Code: code, A: a, B: b})
			}
		}
	}
	for _, code := range []byte{0, 1, 2} { // null / delete / type swap on two nodes
		for a := range byte(20) {
			for a2 := a + 1; a2 < 20; a2++ {
				try(hostile.Op{Code: code, A: a, B: 1}, hostile.Op{Code: code, A: a2, B: 1})
			}
		}
	}
	return out
}

func FuzzJWKSCacheHostileRefetch(f *testing.F) {
	f.Add([]byte{}) // pristine control
	a, b := hostileKeys()
	valid := hostileJWKS(&a.PublicKey)
	for _, p := range []hostile.Program{
		{Status: 13}, {Status: 15}, {Status: 16}, {Status: 6}, {Status: 7}, // 404, 429, 500, 301, 302
		{Status: 4}, {Status: 3}, // 204, 202 (accepted-looking 2xx that is not 200)
		{Trunc: 17}, {Trunc: 2}, // truncated body
		{Enc: 2}, {Enc: 3}, // gzip bomb, corrupt gzip
		{Frame: 1}, {Frame: 3}, {Frame: 9}, // length / close-delimited framing
		{Fault: 1}, {Fault: 2}, {Fault: 4}, {Fault: 6}, {Fault: 8}, // transport faults
		{Redir: 1}, {Redir: 2}, {Redir: 3}, // cross-origin, loop, same-origin once
		{CT: 3},
		{Ops: []hostile.Op{{Code: 7, A: 0, B: 3}}},  // oversized list
		{Ops: []hostile.Op{{Code: 5, A: 0, B: 3}}},  // deep nesting
		{Ops: []hostile.Op{{Code: 3, A: 1, B: 1}}},  // duplicate member
		{Ops: []hostile.Op{{Code: 14, A: 3, B: 6}}}, // crossover
		// CI run 50988409802 (PR #5891): corrupt gzip trailer over a set without
		// k1 was accepted as complete and dropped the cached key.
		{Occ: 2, Enc: 3, Ops: []hostile.Op{{Code: 0, A: 50, B: 48}, {Code: 49, A: 56, B: 48}}},
		// #5607: k1's "n" is null beside a good k2; the cached k1 must stay.
		{Ops: []hostile.Op{{Code: 0, A: 7, B: 0}}},
	} {
		f.Add(hostile.Encode(p))
	}
	for _, p := range jwksNoUsableSeeds(valid, 8) {
		f.Add(hostile.Encode(p))
	}

	f.Fuzz(func(t *testing.T, prog []byte) {
		h := runJWKSCacheRefetch(t, a, b, hostile.Decode(prog))
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// TestJWKSCacheRefetchNoUsableSeedsExist keeps the seed search honest: if the
// document or the mutator changes so that no empty/unparseable key set can be
// produced, the seeds would silently vanish and the "empty or all-unparseable
// second response" part of the oracle would go unexercised.
func TestJWKSCacheRefetchNoUsableSeedsExist(t *testing.T) {
	a, _ := hostileKeys()
	valid := hostileJWKS(&a.PublicKey)
	if strictJWKSUsableKeys(valid) != 2 {
		t.Fatalf("pristine document: strict usable keys = %d, want 2", strictJWKSUsableKeys(valid))
	}
	seeds := jwksNoUsableSeeds(valid, 8)
	if len(seeds) < 2 {
		t.Fatalf("only %d no-usable-key seeds found", len(seeds))
	}
	var empty, unparseable bool
	for _, p := range seeds {
		body := p.MutateBody(valid)
		var d struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if json.Unmarshal(body, &d) == nil {
			if len(d.Keys) == 0 {
				empty = true
			} else {
				unparseable = true
			}
		}
	}
	if !empty && !unparseable {
		t.Fatalf("seed search produced no decodable no-usable set")
	}
}

// runJWKSCacheRefetch runs one program against the second fetch (see the file
// comment) and applies the oracles; the caller calls Finish.
func runJWKSCacheRefetch(t testing.TB, a, b *rsa.PrivateKey, p hostile.Program) *hostile.Harness {
	t.Helper()
	valid := hostileJWKS(&a.PublicKey)
	pristine := p.Pristine()
	p.Occ = 2 // request 1 (priming) pristine, every later request mutated
	h := hostile.New(hostile.Config{
		Routes: []hostile.Route{{Name: "jwks", Method: "GET", Prefix: "/jwks", Valid: func(int, *http.Request) hostile.Resp {
			return hostile.Resp{Status: 200, CT: "application/json", Body: valid}
		}}},
		Program: p, AllowRedirect: true, RequestCeiling: 4,
	})

	res, err := NewHTTPJWKSResolver(map[string]string{hostileIssuer: h.URL() + "/jwks"})
	if err != nil {
		h.Close()
		t.Fatalf("resolver: %v", err)
	}
	v, err := NewOIDCVerifier([]OIDCTrustedIssuer{{Issuer: hostileIssuer, Audiences: []string{hostileAud}}}, res)
	if err != nil {
		h.Close()
		t.Fatalf("verifier: %v", err)
	}

	// 1. prime through the real fetch path, outside Harness.Run: the mutation
	// program's short deadline must not decide whether the cache is primed.
	pctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, _, perr := v.Verify(pctx, hostileToken(a))
	cancel()
	res.mu.Lock()
	entry := res.cache[hostileIssuer]
	if perr == nil && entry != nil {
		// 2. age: past the TTL, inside the stale grace, refetch not rate-limited.
		entry.fetchedAt = time.Now().Add(-(jwksCacheTTL + jwksStaleGrace/2))
		res.lastFetchAttempt[hostileIssuer] = time.Now().Add(-2 * jwksMinRefetchInterval)
	}
	res.mu.Unlock()
	if perr != nil || entry == nil {
		h.Violate("HARNESS: priming Verify failed (%v) or left no cache entry; the second fetch cannot be judged", perr)
		return h
	}
	primed := len(h.Served("jwks"))

	// 3./4. hostile refetch.
	var iss, sub string
	errA := h.Run("OIDCVerifier.Verify(legit token, expired cache)", func(ctx context.Context) error {
		var e error
		iss, sub, e = v.Verify(ctx, hostileToken(a))
		return e
	})
	recs := h.Served("jwks")
	if len(recs) <= primed {
		h.Violate("HARNESS: the aged cache entry caused no second request to the JWKS route (served %d, primed %d)", len(recs), primed)
		return h
	}
	last := recs[len(recs)-1]

	if pristine {
		res.mu.Lock()
		e2 := res.cache[hostileIssuer]
		replaced := e2 != nil && time.Since(e2.fetchedAt) < time.Minute
		res.mu.Unlock()
		if errA != nil || iss != hostileIssuer || sub != "alice" {
			h.Violate("O6 LIVENESS: pristine second fetch: Verify returned %q %q %v", iss, sub, errA)
		} else if !replaced {
			h.Violate("O6 LIVENESS: pristine second fetch verified but did not replace the aged cache entry (control passed on the stale fallback)")
		}
	}

	switch {
	case errA == nil:
		if iss != hostileIssuer || sub != "alice" {
			h.Violate("O5/identity: verified identity %q %q differs from the token", iss, sub)
		}
	case hostile.HasDuplicateKeys(last.Seen):
		// duplicate member names: no single reading (RFC 8259)
	case last.Status == 200 && last.Complete && last.Redirect == 0 &&
		!strictJWKSHasKey(last.Seen, &a.PublicKey) && strictJWKSUsableKeys(last.Seen) > 0 &&
		!strictJWKSListsUnparsedKid(last.Seen, hostileKid):
		// a complete 200 set that retires our kid (absent, other use, or rotated
		// to another key) and publishes another usable one replaces the entry.
	default:
		h.Violate("O5/cached-key-lost: a token signed by a cached key failed (%v) after a hostile refetch that is not a complete 200 set retiring that kid and publishing another usable key (final exchange: status %d, complete %v, redirect %d, %d body bytes, strict usable keys %d, kid listed but unparsed %v)",
			errA, last.Status, last.Complete, last.Redirect, len(last.Seen), strictJWKSUsableKeys(last.Seen), strictJWKSListsUnparsedKid(last.Seen, hostileKid))
	}

	var fiss, fsub string
	errB := h.Run("OIDCVerifier.Verify(attacker-signed token)", func(ctx context.Context) error {
		var e error
		fiss, fsub, e = v.Verify(ctx, hostileToken(b))
		return e
	})
	if errB == nil {
		h.Violate("O5/FORGED-IDENTITY: a token signed by an attacker key verified as %q %q after a hostile refetch", fiss, fsub)
	}
	return h
}
