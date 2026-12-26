- **INV-GRPC-failed-token-budget-before-lookup** The gRPC auth interceptor asks the per-peer
  failed-token budget BEFORE validating a token against the store (`authenticateRequest` calls
  `Admit` after extracting the token): a peer that has spent its budget gets ResourceExhausted
  with no store lookup unless a refilled token pays for exactly one, and a call that did not fail
  hands its token back. Keyed by `addrbudget.Key` (IPv6 by /64, IPv4-mapped as IPv4), capped at
  100,000 peers with least-recently-used eviction; same rule and stated cost as
  `INV-MW-failed-token-budget-before-lookup`. Why: AUTH-BUDGET-EXACT-1 (report F2 and F3, the
  HTTP order mirrored on gRPC). Guard: `interceptors`
  `TestAuthInterceptor_SpentFailureBudgetSkipsStoreLookup`,
  `TestGRPCTokenAuthFailureBudget_OneSlash64IsOneBudget`.
