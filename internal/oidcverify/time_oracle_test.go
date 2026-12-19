package oidcverify

// ORACLE-TIME-1: federated token acceptance driven through the virtual-time
// oracle (internal/fuzzutil/timeoracle, docs/fuzzing/time-oracle.md). The
// window is stated from the documented claims and the 60 s clock-skew leeway:
// a token with nbf = start+5m and exp = start+10m is accepted from nbf-60s up
// to, not including, exp+60s.

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timeoracle"
)

func TestTimeOracle_OIDCNotBeforeAndExpiry(t *testing.T) {
	const leeway = 60 * time.Second
	key := oidcScheduleKey(t)
	start := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC) // whole second: claims are integer seconds
	nbf, exp := 5*time.Minute, 10*time.Minute
	s := timeoracle.Subject{
		Rule: timeoracle.Rule{
			Name: "oidc-nbf-exp", Kind: timeoracle.KindNotYet, Config: "token nbf/exp claims, clock-skew leeway 60s",
			From: nbf - leeway, To: exp + leeway, ToOpen: true, JumpSafe: true,
		},
		Create: func(tb testing.TB, c *timeoracle.Clock) func() bool {
			v, err := NewOIDCVerifier(
				[]OIDCTrustedIssuer{{Issuer: oidcSchedIss, Audiences: []string{oidcSchedAud}}},
				staticResolver{kid: oidcSchedKid, key: &key.PublicKey},
			)
			if err != nil {
				tb.Fatal(err)
			}
			v.SetClockForTesting(c.Now)
			jt := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": oidcSchedIss, "aud": oidcSchedAud, "sub": "svc",
				"iat": start.Unix(), "nbf": start.Add(nbf).Unix(), "exp": start.Add(exp).Unix(),
			})
			jt.Header["kid"] = oidcSchedKid
			raw, err := jt.SignedString(key)
			if err != nil {
				tb.Fatal(err)
			}
			return func() bool {
				_, _, _, verr := v.VerifyWithExpiry(context.Background(), raw)
				return verr == nil
			}
		},
	}
	timeoracle.Require(t, timeoracle.Boundaries(t, start, s))
	table := []time.Duration{time.Nanosecond, time.Second, 59 * time.Second, nbf - leeway, nbf, exp, exp + leeway - 1, exp + leeway, exp + leeway + 1, time.Hour}
	for seed := uint64(1); seed <= 6; seed++ {
		timeoracle.Require(t, timeoracle.Schedule(t, start, s, timeoracle.RandomSteps(seed, 40, table)))
	}
}
