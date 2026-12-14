- **INV-KSYNC-fetcher-resource-bounded** The Keyorix fetcher dials only its configured
  loopback/allow-listed server — never a redirect- or response-chosen host (air-gap) — and
  its per-call cost is a CONSTANT number of requests that no server-supplied number can
  raise: a fetch on a fresh fetcher makes at most 3 (`maxFetchRequestsFirstCall`: resolve
  the environment, look the secret up by name, read the value), a fetch with the
  environment id cached (`envCacheTTL`, 10 min) at most 2. It follows no redirect and
  retries nothing but an HTTP 429 answer (the per-principal rate limit), at most
  `backoffMaxAttempts` (5) tries per request, each wait capped at `backoffMaxWait` (30 s)
  and ended by the context; so a call is at most 3 x 5 requests, and a 429 is never
  `ErrUpstreamGone`. Every response body is capped at `maxResponseBodyBytes`, so the
  volume per call is at most fifteen capped bodies (three without a 429). Nothing a server claims (`total_pages`,
  a list length) is used as a loop bound: the secret list route is not called at all
  (`resolveID` asks `GET /api/v1/secrets/by-name`, ADR-133). It leaks no goroutines/fds
  across calls. Why: before ADR-133 `resolveID` walked the environment list page by page
  (cap `maxSecretListPages` = 1000, removed), which the hostile-server fuzz target
  measured as 1001 backend requests for one call (oracle O8, input e1ae25bf8a95148c) and
  which repeated on every mapping of every sync cycle. Guard:
  `TestFetcher_RequestsPerCallAreConstant` (`internal/k8ssync`; a counting server holding
  100 / 5,000 secrets and a hostile claim of millions of list pages; red on the list walk:
  52 requests for 5,000 secrets, watched fail), `FuzzKeyorixFetcherHostileServer`
  (`RequestCeiling: maxFetchRequestsFirstCall * backoffMaxAttempts`, oracle O8),
  `TestDoWithBackoffBoundedAttempts` (the 5-try bound), `FuzzK8sSyncFetcherResource`
  with `TestResguardK8sSyncOversizedAnswerRedGreen` (resguard `net_bytes_in`/`alloc_bytes`
  budget `testdata/resguard-k8ssync-fetcher.json`).
  NOT covered: a 10 MiB body per request is still allowed (three of them per call, no
  per-call byte or time budget beyond the 30 s per-request timeout); real operator RSS in
  a cluster was not measured.
