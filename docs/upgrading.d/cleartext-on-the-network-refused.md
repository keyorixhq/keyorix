## Cleartext listeners on the network: refused outside proxy mode (ADR-126)

**What changes.** An enabled HTTP or gRPC listener without TLS on an address other than loopback
(`host: "0.0.0.0"`, `"::"` or a LAN IP; an unset host is 127.0.0.1 and is not affected) used to
start with one `WARNING` line unless `security.require_transport_tls` was set. It now refuses to
start, unless `server.certificates.source: proxy` says a TLS-terminating proxy is in front. This
holds for `--dev` configs too. A listener bound to an address other than loopback whose
`server.certificates.names` lists only loopback names is refused as well.

**Upgraded deployments get a grace period.** A deployment whose database already has users is
only warned, on every start, and `admin validate --posture` reports a `tls` deviation, until:

- it starts once without cleartext on the network (from then on the rule is enforced for good), or
- it runs release v0.100.0 or later, which refuses whatever the database says.

A fresh install is enforced from its first start. A build without a release version (a plain
`go build`) is enforced too.

**What to do**, one of:

- turn TLS on for the listener (`server.certificates`, or the listener's `tls` block);
- bind the listener to `127.0.0.1` (its `host` setting) if nothing else needs to reach it;
- behind a reverse proxy or load balancer that terminates TLS (the `server/config/production.yaml`
  shape with a non-loopback `host`), declare it:

  ```yaml
  server:
    certificates:
      source: proxy
    http:
      trusted_proxies: ["10.0.0.5"]   # every proxy / balancer address or network
  ```

**Proxy mode filters peers.** With `source: proxy`, a cleartext listener (HTTP and gRPC) answers only
loopback and the addresses in `server.http.trusted_proxies`. Any other peer is disconnected, logged
(at most one line every 10 s) and counted in `keyorix_proxy_peer_refused_total{listener}`. Start-up
refuses an empty list, or one that matches every address. Posture shows the ranges: a range that is
too wide reopens cleartext to it.
