- **INV-MW-failed-token-budget-before-lookup** The per-address failed-token budget is asked
  BEFORE the token store lookup, not after it: on a token-cache miss `handleAuthRequest` calls
  `globalTokenAuthFailureLimiter.Admit`, which reserves one token (burst 10, refill 1/s) for
  every lookup and answers 429 with no store lookup when none is left. The reservation is the
  check, so a simultaneous burst reaches the store at most as often as the tokens left allow,
  whether or not the address has failed before. A lookup that did not fail (valid token,
  transient store error) hands its token back; a positive cache hit never reaches the limiter.
  The budget is keyed by `addrbudget.Key` (IPv4 address, IPv4-mapped as IPv4, IPv6 /64) and
  holds at most 100,000 keys, least recently used evicted first. Cost, stated: more than 10
  simultaneous uncached lookups of different tokens from one address or /64 get 429 (misses of
  the same token share one lookup, INV-MW-same-token-lookup-coalesced) until the ones in flight hand
  their tokens back (cached tokens are unaffected), and a client behind the same address or /64
  as an attacker who keeps the budget spent waits for a refilled token (at most about a second)
  on each uncached token. Why: AUTH-BUDGET-EXACT-1 (report F2: 500 wrong tokens from one address
  cost 500 lookups, the budget allowed 11; REVIEW-6150-DEEP-1 M1: the same 500 from a fresh
  address still cost 500 while only a spent address reserved; F3: each IPv6 address had its own
  budget, and the map had no hard cap). Guard:
  `TestHandleAuthRequest_SpentFailureBudgetSkipsStoreLookup`,
  `TestHandleAuthRequest_FreshAddressConcurrentBurstBoundedLookups`,
  `TestTokenAuthFailureBudget_OneSlash64IsOneBudget`, `internal/addrbudget`
  `TestFailureLimiter_*`. Not covered: the principal rate limiter's IP fallback, which is a
  separate budget (also keyed by `addrbudget.Key`).
