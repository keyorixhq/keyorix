### Changed
- **Cleartext on the network is refused outside proxy mode (ADR-126 PR-6).** An HTTP or gRPC listener without TLS on an address other than loopback now refuses to start, `--dev` included, unless `server.certificates.source: proxy` is set. A non-loopback bind whose `server.certificates.names` are loopback-only is refused too. Upgraded deployments (users in the database) are only warned, and get a posture deviation, until they start once without cleartext on the network or run release v0.100.0. Fresh installs and builds without a release version are enforced at once. See `docs/upgrading.d/cleartext-on-the-network-refused.md`.

### Added
- **Proxy-mode peer filter.** With `server.certificates.source: proxy`, cleartext listeners answer only loopback and `server.http.trusted_proxies`; other peers are disconnected, logged (rate-limited) and counted in `keyorix_proxy_peer_refused_total{listener}`. `admin validate --posture` shows the trusted ranges.
