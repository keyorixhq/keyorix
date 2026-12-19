package core

// ORACLE-TIME-1: the credential and limiter decisions of internal/core driven
// through the virtual-time oracle (internal/fuzzutil/timeoracle,
// docs/fuzzing/time-oracle.md). Each decision's window comes from its
// documented configuration (restated here, not read from the code under
// test), and is probed at one tick before, at, and one tick after every edge,
// then through seeded schedules that interleave advances with wall-clock
// steps in both directions.

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timeoracle"
)

// timeOracleStart is the instant buildClockFuzzWorld mints its credentials at.
var timeOracleStart = time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)

// worldSubject builds a subject over the shared clock-fuzz world: one session,
// one PAT and one lease minted at timeOracleStart, all read through the
// core's injected clock.
func worldSubject(rule timeoracle.Rule, check func(ctx context.Context, w *clockFuzzWorld) bool) timeoracle.Subject {
	return timeoracle.Subject{Rule: rule, Create: func(tb testing.TB, c *timeoracle.Clock) func() bool {
		w := buildClockFuzzWorld(tb.(*testing.T))
		w.core.SetClockForTesting(c.Now)
		return func() bool { return check(context.Background(), w) }
	}}
}

// timeOracleSteps are the advances the seeded schedules draw from: the
// window's own edges plus and minus a tick, and some ordinary spans.
func timeOracleSteps(w time.Duration) []time.Duration {
	return []time.Duration{time.Nanosecond, time.Second, time.Minute, w / 2, w - 1, w, w + 1, 2 * w}
}

func requireDecision(t *testing.T, s timeoracle.Subject, seeds int) {
	t.Helper()
	timeoracle.Require(t, timeoracle.Boundaries(t, timeOracleStart, s))
	for seed := uint64(1); seed <= uint64(seeds); seed++ {
		timeoracle.Require(t, timeoracle.Schedule(t, timeOracleStart, s,
			timeoracle.RandomSteps(seed, 40, timeOracleSteps(s.Rule.To))))
	}
}

// Session access token: valid until its access TTL (default 24h), the instant
// of expiry itself still valid; a backward wall-clock step never revives it.
func TestTimeOracle_SessionAccessTTL(t *testing.T) {
	s := worldSubject(timeoracle.Rule{
		Name: "session-access-ttl", Kind: timeoracle.KindExpiry, Config: "auth.session_access_ttl (default 24h)",
		To: 24 * time.Hour, JumpSafe: true,
	}, func(ctx context.Context, w *clockFuzzWorld) bool {
		_, _, err := w.core.ValidateSessionToken(ctx, w.sessionToken)
		return err == nil
	})
	requireDecision(t, s, 4)
}

// Personal access token with an explicit expiry: same edge semantics.
func TestTimeOracle_PATExpiry(t *testing.T) {
	s := worldSubject(timeoracle.Rule{
		Name: "pat-expires-at", Kind: timeoracle.KindExpiry, Config: "expires_at given at creation",
		To: clockFuzzCredentialTTL, JumpSafe: true,
	}, func(ctx context.Context, w *clockFuzzWorld) bool {
		_, _, _, _, err := w.core.ValidatePATToken(ctx, w.patToken)
		return err == nil
	})
	requireDecision(t, s, 4)
}

// Dynamic-secret lease renewal: refused at the creation instant (a renewal
// would extend nothing), accepted strictly inside the TTL, refused at expiry.
// Renewal changes the lease, so it is probed at the edges only, plus one
// scripted schedule whose accepted probe cannot precede another: expire, then
// step the wall clock back beyond the regression tolerance.
func TestTimeOracle_LeaseRenewal(t *testing.T) {
	s := worldSubject(timeoracle.Rule{
		Name: "lease-renewal", Kind: timeoracle.KindLeaseTTL, Config: "dynamic secret default_ttl_seconds (60s here)",
		FromOpen: true, To: clockFuzzCredentialTTL, ToOpen: true, JumpSafe: true,
	}, func(ctx context.Context, w *clockFuzzWorld) bool {
		_, err := w.core.RenewLease(ctx, w.leaseID, int(clockFuzzCredentialTTL.Seconds()), 1)
		return err == nil
	})
	timeoracle.Require(t, timeoracle.Boundaries(t, timeOracleStart, s))
	timeoracle.Require(t, timeoracle.Schedule(t, timeOracleStart, s, []timeoracle.Step{
		{Kind: timeoracle.StepAdvance, D: clockFuzzCredentialTTL + 1},
		{Kind: timeoracle.StepProbe},
		{Kind: timeoracle.StepJump, D: -55 * time.Second},
		{Kind: timeoracle.StepProbe},
	}))
}

// The in-memory fallback limiters that stand in for the login-attempt store
// when it is unavailable: with the budget spent, the next attempt is refused
// until the window has fully passed (an attempt made at T still counts at
// T+window, and is gone one tick later).
func TestTimeOracle_AuthFallbackWindows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		b      authBudget
		limit  int
		window time.Duration
		config string
	}{
		{"login-fallback", loginBudget, 10, 15 * time.Minute, "LoginMaxAttempts 10 per LoginWindow 15m"},
		{"password-reset-fallback", passwordResetBudget, 2, 15 * time.Minute, "PasswordResetMaxAttempts 5 (halved on the fallback) per PasswordResetWindow 15m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.b.window != tc.window {
				t.Fatalf("%s: configured window %v differs from the documented %v; update the rule after reading the setting's documentation", tc.name, tc.b.window, tc.window)
			}
			rule := timeoracle.Rule{Name: tc.name, Kind: timeoracle.KindLockout, Config: tc.config, From: tc.window, FromOpen: true, To: -1}
			create := func(tb testing.TB, c *timeoracle.Clock) (*KeyorixCore, string) {
				core := NewKeyorixCore(nil)
				core.SetClockForTesting(c.Now)
				for range core.fallbackLimit(tc.b) {
					if !core.budgetFallbackTryReserve(tc.b, "198.51.100.7") {
						tb.Fatal("the budget refused an attempt while it was not yet spent")
					}
				}
				return core, "198.51.100.7"
			}
			// Edges: the real reservation path, one fresh limiter per probe.
			edge := timeoracle.Subject{Rule: rule, Create: func(tb testing.TB, c *timeoracle.Clock) func() bool {
				core, key := create(tb, c)
				return func() bool { return core.budgetFallbackTryReserve(tc.b, key) }
			}}
			timeoracle.Require(t, timeoracle.Boundaries(t, timeOracleStart, edge))
			// Schedules: the read path, so probing does not add attempts.
			read := timeoracle.Subject{Rule: rule, Create: func(tb testing.TB, c *timeoracle.Clock) func() bool {
				core, key := create(tb, c)
				return func() bool { return !core.budgetFallbackLimitedWithStored(tc.b, key, 0) }
			}}
			// The limiter counts attempts by wall time and keeps no watermark,
			// so wall-clock steps backwards are outside its contract and the
			// schedules use forward steps only.
			for seed := uint64(1); seed <= 6; seed++ {
				timeoracle.Require(t, timeoracle.Schedule(t, timeOracleStart, read,
					timeoracle.WithoutBackwardJumps(timeoracle.RandomSteps(seed, 40, timeOracleSteps(tc.window)))))
			}
		})
	}
}
