## `security.require_transport_tls` now accepts `server.certificates.source: proxy`

With `server.certificates.source: proxy` the cleartext listener is the intended shape (TLS ends at
your proxy or load balancer), so it no longer conflicts with `security.require_transport_tls: true`.
Before, the server refused to start on that combination ("listener has no TLS but
security.require_transport_tls is set") and `keyorix-server admin validate` reported a `tls`
deviation, which is why the proxy topology (`server/config/production.yaml`) had to set
`require_transport_tls: false`.

**What to do:** if you set `require_transport_tls: false` only because of the proxy, you can set it to
`true` now. Nothing else changes; leaving it `false` keeps working.

What the requirement means in proxy mode, and what it does not:

- It is met only while `server.http.trusted_proxies` is a list the server can enforce. The server
  then answers only loopback and those networks on the TLS-less listener (HTTP and gRPC, on any bind
  address) and closes every other peer before reading a byte. An empty list, an entry that is not an
  IP or CIDR, or entries that together match every address are still refused at start, with the
  requirement on or off.
- The hop from the proxy to the server stays cleartext. The requirement says "no client can reach the
  cleartext listener except through your proxy", not that the hop is encrypted. If that hop crosses a
  network you do not control, use `source: private-ca`, `byo` or `acme` and keep TLS on the listener.
- With any other source (`private-ca`, `byo`, `acme`, or none) a listener without TLS is still
  refused when `require_transport_tls` is set.

`keyorix-server admin validate` reports a proxy-mode cleartext listener as informational (the existing
"TLS terminated at proxy" line) whether or not the requirement is set.
