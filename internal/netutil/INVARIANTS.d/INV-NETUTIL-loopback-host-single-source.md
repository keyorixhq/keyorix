- **INV-NETUTIL-loopback-host-single-source** "May this URL or listener use plaintext because it
  never leaves the host" has one answer, `IsLoopbackHost`: `localhost` compared case-insensitively,
  or an IP literal for which `net.IP.IsLoopback` is true (127.0.0.0/8, `::1`, IPv4-mapped
  127.0.0.0/8). Bracketed literals, `host:port` and the trailing-dot `localhost.` are not loopback;
  no DNS lookup is made. Every outbound-URL TLS check (evidencesink, notifychan, SIEM, OIDC JWKS,
  SSO discovery, RFC 3161 notary, k8ssync fetcher, the MCP server's KEYORIX_URL check) and the
  listener, bind-log and WebAuthn-origin checks (servercert, server/admin posture, server
  `bindScopeNote`, config) call it; no production root-module package keeps its own copy. Why:
  CORE-ARCH-B7-1 found eleven copies with three answers (case-sensitive `localhost`, a
  case-insensitive one, and a three-literal list in config), on a security-relevant decision.
  Guard: `internal/netutil` `TestIsLoopbackHost` (the rule, case table) and
  `TestNoLocalLoopbackHostCopies` (no `func(string) bool` outside `internal/netutil/loopback.go`
  has the copy shape or a loopback-host name without delegating; allowlist empty; self-test
  `TestNoLocalLoopbackHostCopies_FlagsPlantedCopies`). **Not covered**: nested modules (the copies in
  `operator/internal/keyorix` and `migrate/internal/vaultdiff` stay, those modules do not depend on
  the root module); checks with another signature, which review catches; the deliberately stricter
  `internal/k8ssync/config.go` `validateKeyorixURL` (only the literal `localhost`, K8SSYNC-007; it
  runs before the fetcher check and stays the effective rule there); and the test-harness-only
  inline checks in `scripts/e2e/livereplay/loopback.go`, `scripts/e2e/sdkdiff/loopback.go`,
  `scripts/metrics/surfacewalk/startup.go` and `scripts/fuzzing/learner2zap/main.go`, which guard a
  harness target and never gate product plaintext.
