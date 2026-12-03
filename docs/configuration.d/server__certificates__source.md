### `server.certificates.source`

One of `private-ca`, `byo`, `acme` or `proxy`. Absent (the whole `server.certificates` block
missing) is the legacy behaviour: `server.http.tls` / `server.grpc.tls` certificate files with hot
reload, or `server.http.tls.auto_cert`. Nothing changes for a config without the block.

The block declares one TLS identity for the server, chosen once (ADR-126). It is separate from
the per-listener `tls_mode` (the TLS version policy). The block is read and validated at start-up
and a mistake is refused in plain words. `private-ca` and `byo` are served; `acme` is not wired
yet (the listeners keep their `server.http.tls` / `server.grpc.tls` files).

With `private-ca`, every enabled listener must have `tls.enabled: true` and `auto_cert` off; its
`cert_file`/`key_file` are not used (a log line says so) and need not be set. Storage encryption
must be on: the CA's issuer key is kept in the database encrypted under the data encryption key.
The first start creates the CA and prints its fingerprint; `keyorix-server admin tls status`
prints the same block later.

| Source | Meaning | Required |
|---|---|---|
| `private-ca` | Keyorix runs a small private CA limited to your names and issues and renews its own server certificate | `server.certificates.names` |
| `byo` | A certificate and key from your organisation's PKI | `server.certificates.names`, `server.certificates.byo.cert_file`, `server.certificates.byo.key_file` |
| `acme` | A certificate from an ACME CA (Let's Encrypt, or an internal one) | a domain in `server.certificates.names` |
| `proxy` | TLS ends at a proxy or load balancer; Keyorix answers only the proxies in cleartext | `server.http.trusted_proxies` |

With `proxy`, every `server.http.trusted_proxies` entry must be an IP address or CIDR network
without an IPv6 zone, and the list must not match every client: a `/0` network, its IPv4-mapped
spellings (`::ffff:0.0.0.0/96`), or networks that together cover all IPv4 or all IPv6 addresses
(`0.0.0.0/1` plus `128.0.0.0/1`) are refused.

Setting any other `server.certificates` key while `source` is empty, or a sub-block for another
mode (for example `private_ca` under `source: byo`), is refused, because it would be ignored.

```yaml
server:
  certificates:
    source: private-ca
    names:
      - keyorix.lab.example
      - 10.20.0.5
```
