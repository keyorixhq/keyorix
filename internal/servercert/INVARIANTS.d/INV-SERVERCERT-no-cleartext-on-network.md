- **INV-SERVERCERT-no-cleartext-on-network** An enabled listener without TLS on a bind address other
  than loopback starts only under `server.certificates.source: proxy`. There its listener is
  wrapped by the peer filter: only loopback and `server.http.trusted_proxies` peers are handed to
  the server, any other peer (or a non-TCP address) is closed first, and a list `Validate` would
  refuse (`config.ProxyPeerPrefixes`) refuses to serve. A non-loopback bind with loopback-only
  `server.certificates.names` is refused in every mode. Start-up (`server/cleartext_rule.go`),
  posture (`collectTLSPosture`) and `admin diagnose` (`diagnoseTransport`) judge this through the one
  `JudgeCleartextRule` (built on `CleartextOnNetwork`, `CleartextRuleError` and
  `LoopbackNamesOnNetwork`). The only softening is the ADR-126 2.8 upgrade
  grace: an upgraded deployment without the `adr126.cleartext_rule.enforced` marker, on a release
  below `CleartextGraceEndsRelease`, is warned. A dev build is enforced.
  Guard: `internal/servercert` `TestCleartextOnNetwork_Matrix`, `TestLoopbackNamesOnNetwork`,
  `TestCleartextGraceOpen`, `TestJudgeCleartextRule`; `server` `TestCleartextVerdict_EveryCallSiteUsesJudge`; `internal/config` `TestProxyPeerPrefixes`; `server`
  `TestEnforceCleartextRule`, `TestPeerFilterListener_AcceptsOnlyProxiesAndLoopback`,
  `TestServingListener_ProxyModeFiltersCleartext`; `server/admin` `TestCollectTLSPosture_CleartextRule`.
  **Not covered**: a container's published port or a Docker/nginx front (ADR-126 1.2, PR-8) is
  outside the server's view. The filter trusts the TCP peer address and cannot tell a NAT/SNAT
  that rewrites it.
