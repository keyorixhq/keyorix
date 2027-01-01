package middleware

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/keyorixhq/keyorix/internal/addrbudget"
	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/ratelimitmetrics"
)

// PrincipalRateLimit enforces a general per-authenticated-principal request budget
// across the whole authenticated API surface (#163). Before this, only login had
// any rate limiting; a handful of system.read-gated endpoints (compliance posture,
// deployment-wide secrets-inventory export) walk the entire deployment per call, so
// a broadly-privileged system.read holder could drive up their own deployment's DB
// load with repeated calls. This is a nuisance backstop, not an authorization
// boundary: every route it guards is already permission-gated, so the intent is
// bounding how hard one already-authorized principal can hammer expensive
// endpoints, not preventing access.
//
// Token-bucket per principal (falling back to source IP for the rare request that
// reaches this middleware unauthenticated), in-memory and per-process — unlike the
// DB-backed cluster-wide login limiter (rate_limit.go), a self-inflicted-cost
// nuisance control doesn't need cross-replica coordination, and keeping it
// in-memory avoids adding DB load to a middleware whose whole point is reducing
// DB load. Must run AFTER Authentication so the principal is resolved. config.Load
// turns it on by default (50 requests/s, burst 100) unless the file says
// `enabled: false`; the zero RateLimitConfig built in code stays off.
func PrincipalRateLimit(cfg config.RateLimitConfig) func(http.Handler) http.Handler {
	if !cfg.Enabled || cfg.RequestsPerSecond <= 0 {
		log.Printf("Keyorix: notice: the per-principal HTTP request budget is off (server.http.ratelimit.enabled: false); the default is on (50 requests/s, burst 100)")
		return func(next http.Handler) http.Handler { return next }
	}
	burst := cfg.Burst
	if burst <= 0 {
		burst = cfg.RequestsPerSecond
	}
	rl := &principalRateLimiter{
		rps:      rate.Limit(cfg.RequestsPerSecond),
		burst:    burst,
		limiters: make(map[string]*principalBucket),
	}
	return rl.middleware
}

// principalLimiterIdleTTL is how long an idle principal's bucket is kept before a
// sweep evicts it, bounding memory growth from a long-running process seeing many
// distinct principals/IPs over time.
const principalLimiterIdleTTL = 10 * time.Minute

// principalLimiterSweepEvery amortizes the idle-eviction sweep cost by running it
// only every Nth request rather than on every single one.
const principalLimiterSweepEvery = 1000

// principalBucket pairs a token-bucket limiter with the time it was last used.
type principalBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type principalRateLimiter struct {
	mu       sync.Mutex
	limiters map[string]*principalBucket
	rps      rate.Limit
	burst    int
	requests uint64
}

func (rl *principalRateLimiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := rateLimitKey(r)
		// A narrowing operation (revoke, suspend, logout; ADR-142) has its own
		// bucket, so a caller who spent its budget on reads can still revoke.
		if AdmissionClassFromContext(r.Context()) == admission.Narrowing {
			key += "|narrowing"
		}
		if !rl.allow(key) {
			ratelimitmetrics.Reject(ratelimitmetrics.Principal)
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "RateLimited",
				"message": "too many requests; slow down",
				"code":    http.StatusTooManyRequests,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rl *principalRateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.requests++
	if rl.requests%principalLimiterSweepEvery == 0 {
		rl.sweepLocked()
	}
	b, ok := rl.limiters[key]
	if !ok {
		b = &principalBucket{limiter: rate.NewLimiter(rl.rps, rl.burst)}
		rl.limiters[key] = b
	}
	b.lastSeen = time.Now()
	return b.limiter.Allow()
}

// sweepLocked evicts buckets idle longer than principalLimiterIdleTTL. Caller must
// hold rl.mu.
func (rl *principalRateLimiter) sweepLocked() {
	cutoff := time.Now().Add(-principalLimiterIdleTTL)
	for k, b := range rl.limiters {
		if b.lastSeen.Before(cutoff) {
			delete(rl.limiters, k)
		}
	}
}

// rateLimitKey identifies the request's budget bucket: the authenticated user or
// machine identity when present (the overwhelmingly common case on /api/v1, since
// this middleware runs after Authentication), falling back to the client IP for
// the rare unauthenticated request that reaches it.
func rateLimitKey(r *http.Request) string {
	if uc := GetUserFromContext(r.Context()); uc != nil {
		if uc.MachineIdentityID != nil {
			return "machine:" + strconv.FormatUint(uint64(*uc.MachineIdentityID), 10)
		}
		if uc.UserID != 0 {
			return "user:" + strconv.FormatUint(uint64(uc.UserID), 10)
		}
	}
	return "ip:" + addrbudget.Key(hostOnly(r.RemoteAddr))
}

// tokenAuthFailureLimiter enforces a per-address rate limit on failed token
// authentication attempts — PAT, machine, and session tokens alike. Prevents an
// attacker from flooding auth with invalid tokens without bound. Each address
// (addrbudget.Key: an IPv6 client by its /64) is allowed a burst of
// tokenAuthFailureBurst failures, refilling at 1/s; once spent, it is refused
// before the store is asked (AUTH-BUDGET-EXACT-1, see handleAuthRequest). The
// limiter is in-process and not cluster-coordinated (same trade-off as
// PrincipalRateLimit).
const tokenAuthFailureBurst = 10

// tokenAuthFailureMaxKeys caps the addresses the limiter tracks (F3): beyond
// it the least recently used is evicted, which only returns a budget early.
const tokenAuthFailureMaxKeys = 100_000

var globalTokenAuthFailureLimiter = newTokenAuthFailureLimiter()

func newTokenAuthFailureLimiter() *addrbudget.FailureLimiter {
	return addrbudget.NewFailureLimiter(tokenAuthFailureBurst, 1, tokenAuthFailureMaxKeys)
}

// recordTokenAuthFailure records a failed auth attempt for the given source IP
// that needed no store lookup (SCIM's static token), returning false when the
// address has exceeded its failure budget. Caller should respond with 429 in
// that case.
func recordTokenAuthFailure(ip string) bool {
	ok := globalTokenAuthFailureLimiter.Record(ip)
	if !ok {
		ratelimitmetrics.Reject(ratelimitmetrics.FailedAuthIP)
	}
	return ok
}

// ResetTokenAuthFailureLimiterForTest forgets every per-address failure bucket.
// Test servers in one process share globalTokenAuthFailureLimiter and all dial
// from the same client address, so a harness that builds a fresh server calls this
// to start with a full budget. It only empties the map: burst and refill rate are
// unchanged, and production code never calls it.
func ResetTokenAuthFailureLimiterForTest() {
	globalTokenAuthFailureLimiter.Reset()
}
