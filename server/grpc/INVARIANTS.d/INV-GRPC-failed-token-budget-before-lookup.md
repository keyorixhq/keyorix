- **INV-GRPC-failed-token-budget-before-lookup** The gRPC auth interceptor asks the per-peer
  failed-token budget BEFORE validating a token against the store (`authenticateRequest` calls
  `Admit` after extracting the token): every lookup reserves one token, a peer with none left
  gets ResourceExhausted with no store lookup, so a simultaneous burst from a fresh peer is
  bounded as well as one from a spent peer, and a call that did not fail hands its token back. Keyed by `addrbudget.Key` (IPv6 by /64, IPv4-mapped as IPv4), capped at
  100,000 peers with least-recently-used eviction; same rule and stated cost as
  `INV-MW-failed-token-budget-before-lookup`. Why: AUTH-BUDGET-EXACT-1 (report F2 and F3, the
  HTTP order mirrored on gRPC; REVIEW-6150-DEEP-1 M1, the fresh-peer burst). Guard:
  `interceptors` `TestAuthInterceptor_SpentFailureBudgetSkipsStoreLookup`,
  `TestAuthInterceptor_FreshAddressConcurrentBurstBoundedLookups`,
  `TestGRPCTokenAuthFailureBudget_OneSlash64IsOneBudget`.
