- **INV-MW-failed-token-budget-before-lookup** The per-address failed-token budget is asked
  BEFORE the token store lookup, not after it: on a token-cache miss `handleAuthRequest` calls
  `globalTokenAuthFailureLimiter.Admit`, and an address that has spent its budget (burst 10,
  refill 1/s) gets 429 with no store lookup unless a refilled token pays for exactly one.
  A lookup that did not fail (valid token, transient store error) hands its token back; a
  positive cache hit never reaches the limiter. An address that has not spent its budget is
  admitted without a reservation, so concurrent cache misses are never refused for being
  concurrent. The budget is keyed by `addrbudget.Key` (IPv4 address, IPv4-mapped as IPv4, IPv6
  /64) and holds at most 100,000 keys, least recently used evicted first. Cost, stated: a client
  behind the same address or /64 as an attacker who keeps it spent waits for a refilled token
  (at most about a second) on each uncached token; its cached token is unaffected. Why:
  AUTH-BUDGET-EXACT-1 (report F2: 500 wrong tokens from one address cost 500 lookups, the
  budget allowed 11; F3: each IPv6 address had its own budget, and the map had no hard cap).
  Guard: `TestHandleAuthRequest_SpentFailureBudgetSkipsStoreLookup`,
  `TestTokenAuthFailureBudget_OneSlash64IsOneBudget`, `internal/addrbudget`
  `TestFailureLimiter_*`. Not covered: the principal rate limiter's IP fallback, which is a
  separate budget (also keyed by `addrbudget.Key`).
