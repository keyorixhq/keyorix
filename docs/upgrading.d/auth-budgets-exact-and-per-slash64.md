## Authentication budgets: exact under concurrency, counted per IPv6 /64

Nothing to configure. What changes for operators and clients:

- **IPv6 clients are counted by their /64.** The login (10 failed attempts per 15 minutes),
  password-reset (5) and SSO-start (20) budgets, the failed-token budget (burst 10, then 1 per
  second) and the per-principal limiter's fallback for a request without a principal now key an
  IPv6 address by its /64. Clients that share a /64 share these budgets. IPv4 is unchanged; an
  IPv4-mapped address (`::ffff:192.0.2.1`) counts as its IPv4 address. Audit events still
  carry the full address.
- **`keyorix-server admin clear-login-lockout --ip <IPv6 address>`** clears the budget of the
  address's /64 and says so: `cleared N counted login attempt(s) for IP 2001:db8:9:1::abc
  (counted under 2001:db8:9:1::/64)`. Attempts recorded before the upgrade under a full IPv6
  address no longer count toward any budget (the count now reads the /64 key) and expire with
  their 15-minute window, so an IPv6 client starts the upgraded server with an unspent budget.
- **Simultaneous bursts get at most the budget through.** A burst of login, password-reset or
  SSO-start requests from one address used to pass the budget check together; now at most the
  limit of them reach the credential check and the rest get 429 at once. A burst larger than
  what is left can get fewer than the limit through. Requests one after another are admitted
  up to the limit, as before. A client that fires parallel logins from one address may see
  429 sooner than before.
- **Failed-token 429 comes before the lookup.** Every request whose token is not cached
  reserves one unit of the failed-token budget before the database lookup and hands it back
  when the token is valid; with none left it is answered 429 (gRPC `ResourceExhausted`)
  without a lookup. So more than 10 simultaneous uncached lookups from one address or /64 get
  429 until the ones in flight finish; cached tokens are unaffected. A legitimate client behind
  the same address or /64 as such a caller may wait up to about a second, or get 429 and
  retry, for each uncached token; a token it already used successfully is served from the
  cache as before.
- **Connections.** The server does not limit the number of connections; set per-client and
  total limits at the load balancer and through the file-descriptor limit. See
  [the timeouts matrix](../security/production-hardening-matrix.d/timeouts.md).
