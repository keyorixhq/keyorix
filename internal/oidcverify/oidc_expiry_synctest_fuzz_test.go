package oidcverify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// FuzzOIDCExpirySchedule is a virtual-time harness (SYNCTEST-HARNESS-1,
// docs/fuzzing/synctest-virtual-time.md). Each input decodes to a schedule:
// mint tokens with exp/iat/nbf offsets chosen from boundary tables, rebuild
// the verifier with a different max age, verify one token twice, verify all
// tokens concurrently, with a bounded virtual-time advance after every step.
// The schedule runs inside a testing/synctest bubble, so the verifier's
// default clock (time.Now) is the bubble's fake clock: no clock seam, no real
// waiting, and every boundary (exp+leeway, iat-leeway, max age+leeway) is hit
// to the nanosecond.
//
// FuzzOIDCVerifierClaims (the non-bubble control) can only assert the reject
// direction, because it has no exact clock. Here the clock is exact, so the
// oracles are two-sided:
//
//   - exact model: Verify accepts iff now < exp+60s, now >= iat-60s,
//     now >= nbf-60s (when nbf is set) and now-iat <= maxAge+60s, computed
//     independently from the integer-second claims (golang-jwt's rules, the
//     verifier's leeway and max-age check). An expired credential accepted, or
//     a valid one rejected, fails the input; an accepted token must return its
//     own exp;
//   - idempotency: two back-to-back verifications agree;
//   - monotonicity: a token once rejected as expired is never accepted again,
//     and the clock the schedule sees never runs backwards;
//   - no goroutine leak or deadlock: the concurrent step's goroutines must all
//     finish inside the bubble (synctest fails the input otherwise), and the
//     watchdog in synctestfuzz.Run turns a real-time hang into a crash.
//
// New and unmeasured: declared at low priority in targets.d until the
// pre-registered pve01 comparison (docs/fuzzing/synctest-preregistration.md)
// has run.
func FuzzOIDCExpirySchedule(f *testing.F) {
	key := oidcScheduleKey(f)
	for _, s := range oidcScheduleSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		steps := synctestfuzz.Decode(data, oidcOpCount, oidcMaxSteps, oidcAdvances)
		synctestfuzz.Run(t, func(t *testing.T) {
			if err := runOIDCSchedule(steps, key, 0); err != nil {
				t.Fatal(err)
			}
		})
	})
}

const (
	oidcOpMint = iota
	oidcOpVerifyOne
	oidcOpVerifyAll
	oidcOpRebuild
	oidcOpMintNBF
	oidcOpCount

	oidcMaxSteps  = 24
	oidcMaxTokens = 4
	oidcLeeway    = 60 * time.Second // oidcClockSkew, restated: the model must not read the code it checks

	oidcSchedIss = "https://idp.synctest"
	oidcSchedAud = "keyorix"
	oidcSchedKid = "kid-synctest"
)

// oidcAdvances puts the leeway, the max ages and one tick either side of each
// within a short input.
var oidcAdvances = []time.Duration{
	0,
	time.Nanosecond,
	time.Second - time.Nanosecond,
	time.Second,
	30 * time.Second,
	59 * time.Second,
	60 * time.Second,
	61 * time.Second,
	10 * time.Minute,
	time.Hour,
	23 * time.Hour,
	24 * time.Hour,
}

// Claim offsets in seconds from the minting second; the middle entries sit on
// the leeway boundary.
var (
	oidcExpOffsets = []int64{-3600, -61, -60, -59, -1, 0, 1, 30, 59, 60, 61, 300, 3600, 86400, 2 * 86400, 7 * 86400}
	oidcIatOffsets = []int64{0, -1, -86400, -86460, -86461, 59, 60, 61}
	oidcNbfOffsets = []int64{0, 30, 59, 60, 61, 120, -10, 3600}
	oidcMaxAges    = []time.Duration{0, 10 * time.Minute, time.Hour, 24 * time.Hour}
)

var (
	oidcKeyOnce sync.Once
	oidcKey     *rsa.PrivateKey
	oidcKeyErr  error
)

func oidcScheduleKey(tb testing.TB) *rsa.PrivateKey {
	oidcKeyOnce.Do(func() { oidcKey, oidcKeyErr = rsa.GenerateKey(rand.Reader, 2048) })
	if oidcKeyErr != nil {
		tb.Fatal(oidcKeyErr)
	}
	return oidcKey
}

type oidcSchedToken struct {
	raw           string
	exp, iat      int64
	nbf           int64
	hasNBF        bool
	rejectedAsExp bool // the verifier rejected it at a time the model calls expired
}

// oidcModelAccepts is the independent model: golang-jwt v5's exp/iat/nbf
// comparisons with the verifier's 60s leeway, plus the verifier's max-age rule.
func oidcModelAccepts(now time.Time, tok *oidcSchedToken, maxAge time.Duration) (ok, expired bool) {
	exp := time.Unix(tok.exp, 0)
	iat := time.Unix(tok.iat, 0)
	expired = !now.Before(exp.Add(oidcLeeway))
	if expired {
		return false, true
	}
	if now.Before(iat.Add(-oidcLeeway)) {
		return false, false
	}
	if tok.hasNBF && now.Before(time.Unix(tok.nbf, 0).Add(-oidcLeeway)) {
		return false, false
	}
	if now.Sub(iat) > maxAge+oidcLeeway {
		return false, false
	}
	return true, false
}

// runOIDCSchedule runs one schedule and returns the first oracle violation.
// It must run inside a bubble. clockLag is zero in the harness; the planted
// variant sets it to make the verifier's clock run one tick behind.
func runOIDCSchedule(steps []synctestfuzz.Step, key *rsa.PrivateKey, clockLag time.Duration) error {
	ctx := context.Background()
	maxAge := 24 * time.Hour
	build := func(m time.Duration) (*OIDCVerifier, error) {
		v, err := NewOIDCVerifier(
			[]OIDCTrustedIssuer{{Issuer: oidcSchedIss, Audiences: []string{oidcSchedAud}, MaxTokenAge: m}},
			staticResolver{kid: oidcSchedKid, key: &key.PublicKey},
		)
		if err != nil {
			return nil, err
		}
		if clockLag != 0 {
			v.SetClockForTesting(func() time.Time { return time.Now().Add(-clockLag) })
		}
		return v, nil
	}
	v, err := build(0)
	if err != nil {
		return err
	}
	var tokens []*oidcSchedToken
	last := time.Now()

	check := func(i int, tok *oidcSchedToken) error {
		now := time.Now()
		want, expired := oidcModelAccepts(now, tok, maxAge)
		iss, sub, exp, verr := v.VerifyWithExpiry(ctx, tok.raw)
		got := verr == nil
		switch {
		case got && !want:
			return fmt.Errorf("token %d accepted at %s but the model rejects it (exp=%d iat=%d nbf=%d/%v maxAge=%s): an expired or not-yet-valid credential was accepted",
				i, now.UTC().Format(time.RFC3339Nano), tok.exp, tok.iat, tok.nbf, tok.hasNBF, maxAge)
		case !got && want:
			return fmt.Errorf("token %d rejected at %s but the model accepts it (exp=%d iat=%d nbf=%d/%v maxAge=%s): a valid credential was rejected: %v",
				i, now.UTC().Format(time.RFC3339Nano), tok.exp, tok.iat, tok.nbf, tok.hasNBF, maxAge, verr)
		}
		if got {
			if tok.rejectedAsExp {
				return fmt.Errorf("token %d accepted at %s after it was rejected as expired", i, now.UTC().Format(time.RFC3339Nano))
			}
			if iss != oidcSchedIss || sub != "svc" || !exp.Equal(time.Unix(tok.exp, 0)) {
				return fmt.Errorf("token %d accepted with (%q, %q, %s), want (%q, \"svc\", %s)", i, iss, sub, exp, oidcSchedIss, time.Unix(tok.exp, 0).UTC())
			}
		} else if expired {
			tok.rejectedAsExp = true
		}
		return nil
	}

	for si, st := range steps {
		now := time.Now()
		if now.Before(last) {
			return fmt.Errorf("step %d: the clock ran backwards (%s after %s)", si, now, last)
		}
		last = now
		switch st.Op {
		case oidcOpMint, oidcOpMintNBF:
			// Mint: arg's low nibble picks exp, bits 4-6 pick iat.
			// MintNBF: low nibble picks exp, bits 4-6 pick nbf, iat = now.
			sec := now.Unix()
			tok := &oidcSchedToken{exp: sec + oidcExpOffsets[int(st.Arg&0x0f)], iat: sec}
			hi := int(st.Arg >> 4 & 0x07)
			claims := jwt.MapClaims{"iss": oidcSchedIss, "aud": oidcSchedAud, "sub": "svc", "exp": tok.exp}
			if st.Op == oidcOpMint {
				tok.iat = sec + oidcIatOffsets[hi]
			} else {
				tok.nbf, tok.hasNBF = sec+oidcNbfOffsets[hi], true
				claims["nbf"] = tok.nbf
			}
			claims["iat"] = tok.iat
			jt := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			jt.Header["kid"] = oidcSchedKid
			if tok.raw, err = jt.SignedString(key); err != nil {
				return err
			}
			if len(tokens) < oidcMaxTokens {
				tokens = append(tokens, tok)
			} else {
				tokens[int(st.Arg)%oidcMaxTokens] = tok
			}
		case oidcOpVerifyOne:
			if len(tokens) == 0 {
				break
			}
			i := int(st.Arg) % len(tokens)
			if err := check(i, tokens[i]); err != nil {
				return fmt.Errorf("step %d: %w", si, err)
			}
			if err := check(i, tokens[i]); err != nil { // idempotency: no time has passed
				return fmt.Errorf("step %d (second, idempotency): %w", si, err)
			}
		case oidcOpVerifyAll:
			// Concurrent verifications share the verifier and its watermark
			// mutex; each result is checked against the model at the same
			// virtual instant (no goroutine sleeps, so the clock cannot move).
			errs := make([]error, len(tokens))
			snap := make([]oidcSchedToken, len(tokens))
			for i, tok := range tokens {
				snap[i] = *tok
			}
			var wg sync.WaitGroup
			for i := range snap {
				wg.Go(func() { errs[i] = check(i, &snap[i]) })
			}
			wg.Wait()
			for i, e := range errs {
				if e != nil {
					return fmt.Errorf("step %d (concurrent): %w", si, e)
				}
				tokens[i].rejectedAsExp = snap[i].rejectedAsExp
			}
		case oidcOpRebuild:
			m := oidcMaxAges[int(st.Arg)%len(oidcMaxAges)]
			if v, err = build(m); err != nil {
				return err
			}
			maxAge = m
			if m <= 0 {
				maxAge = 24 * time.Hour
			}
		}
		time.Sleep(st.Advance)
	}
	return nil
}

// oidcScheduleSeeds restates the clock scenarios of oidc_clock_regression_test.go
// and the expiry cases of the claims fuzzer as schedules. Each triple is
// (op, arg, advance index); for a mint, arg's low nibble picks the exp offset
// and bits 4-6 the iat offset (MintNBF: the nbf offset).
func oidcScheduleSeeds() [][]byte {
	const (
		advZero, advTick, advSecMinusTick, advSec, adv30s, adv59s, adv60s, adv61s, adv10m, advHour, adv23h, adv24h = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
	)
	mint := func(expIdx, hiIdx byte) byte { return expIdx | hiIdx<<4 }
	return [][]byte{
		// exp = now: valid for the 60s leeway, rejected on the boundary.
		synctestfuzz.Seed([3]byte{oidcOpMint, mint(5, 0), advZero}, [3]byte{oidcOpVerifyOne, 0, adv59s}, [3]byte{oidcOpVerifyOne, 0, advSecMinusTick}, [3]byte{oidcOpVerifyOne, 0, advTick}, [3]byte{oidcOpVerifyOne, 0, advZero}),
		// expired well past the leeway (claims fuzzer's fail-closed case).
		synctestfuzz.Seed([3]byte{oidcOpMint, mint(0, 0), advZero}, [3]byte{oidcOpVerifyOne, 0, advZero}),
		// iat at exactly maxAge, then one second past maxAge+leeway (max-age regression).
		synctestfuzz.Seed([3]byte{oidcOpMint, mint(14, 2), advZero}, [3]byte{oidcOpVerifyOne, 0, adv60s}, [3]byte{oidcOpVerifyOne, 0, advSec}, [3]byte{oidcOpVerifyOne, 0, advZero}),
		// future iat inside and outside the leeway (future-iat finding).
		synctestfuzz.Seed([3]byte{oidcOpMint, mint(13, 6), advZero}, [3]byte{oidcOpMint, mint(13, 7), advZero}, [3]byte{oidcOpVerifyAll, 0, advSec}, [3]byte{oidcOpVerifyAll, 0, advZero}),
		// nbf ahead: rejected until nbf-60s, then accepted.
		synctestfuzz.Seed([3]byte{oidcOpMintNBF, mint(12, 5), advZero}, [3]byte{oidcOpVerifyOne, 0, adv59s}, [3]byte{oidcOpVerifyOne, 0, advSec}, [3]byte{oidcOpVerifyOne, 0, adv10m}),
		// short max age after a rebuild; a day-long token outlives it.
		synctestfuzz.Seed([3]byte{oidcOpRebuild, 1, advZero}, [3]byte{oidcOpMint, mint(13, 0), adv10m}, [3]byte{oidcOpVerifyOne, 0, adv60s}, [3]byte{oidcOpVerifyOne, 0, advTick}, [3]byte{oidcOpRebuild, 0, advHour}, [3]byte{oidcOpVerifyAll, 0, adv23h}, [3]byte{oidcOpVerifyAll, 0, adv24h}),
		// four tokens across the exp boundary, verified concurrently as time passes.
		synctestfuzz.Seed([3]byte{oidcOpMint, mint(3, 0), advZero}, [3]byte{oidcOpMint, mint(4, 0), advZero}, [3]byte{oidcOpMint, mint(6, 0), advZero}, [3]byte{oidcOpMint, mint(9, 0), adv30s}, [3]byte{oidcOpVerifyAll, 0, adv30s}, [3]byte{oidcOpVerifyAll, 0, adv61s}, [3]byte{oidcOpVerifyAll, 0, adv61s}, [3]byte{oidcOpVerifyAll, 0, advZero}),
	}
}
