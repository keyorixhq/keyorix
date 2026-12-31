- **INV-MW-same-token-lookup-coalesced** Simultaneous token-cache misses for the SAME token share
  one store lookup: the first miss for a key looks the token up (budget reservation included,
  INV-MW-failed-token-budget-before-lookup); a miss for that key arriving while it is in flight
  waits for it, then reads the cache again and, on a hit, is served by the ordinary cache-hit path
  (revocation and liveness re-checked per request, as for every hit). When the leader's lookup
  failed because the store was unavailable or timed out while its own client was still there,
  its waiters answer the same 503 after that one round (nothing served, cached or charged to the
  budget). With nothing cached for any other reason (the leader's client went away, a
  machine-cache flush, a budget refusal) the waiters coalesce again on a fresh lookup that starts
  after the wake; after maxTokenLookupWaits rounds, or once its own context is done, a waiter does
  its own lookup through the budget like any miss. The leader wakes its waiters once
  the result is cached, before its own request is served. An eviction of one token (revoke,
  clear) abandons that token's lookup in flight; a user eviction or machine flush, whose keys are
  not known, abandons all lookups in flight; either way no request waits on a read that predates
  the change, and a later miss starts a new lookup. Distinct tokens are not coalesced, so a
  burst of guesses costs the budget exactly as before; a repeat of a token being looked up carries
  no new guess and costs nothing. Why: BENCH-429-1 (200 parallel requests with one valid machine
  token got 429 "too many invalid token attempts", Retry-After 60, on 0.5-13.6 % of writes each
  time the token's validTokenTTL cache entry expired: every miss reserved the budget of 10).
  Guard: `TestHandleAuthRequest_SameValidTokenBurstIsNotRateLimited`,
  `TestHandleAuthRequest_SameWrongTokenBurstCostsOneLookup`,
  `TestHandleAuthRequest_SameTokenWaitersCoalesceAgainAfterLeaderFails`,
  `TestHandleAuthRequest_SameTokenWaitersDeniedAfterRevokeDuringLookup`,
  `TestHandleAuthRequest_SameTokenWaitersShareLeadersStoreOutage`,
  `TestHandleAuthRequest_SingleTokenEvictionWakesOnlyThatToken` (synctest, no wall-clock timing);
  the eviction release by `TestReissueOneTimePassword_StaleSlowPathWrite/*/intervening` (a
  request after the reissue would otherwise wait on the paused pre-reissue lookup and hang).
  Not covered: the gRPC auth interceptor has no token cache at all; every call reserves its own
  budget unit, so more than 10 overlapping calls from one peer with a valid token are refused
  ResourceExhausted. No first-party client uses gRPC; see BENCH-429-1 report.
