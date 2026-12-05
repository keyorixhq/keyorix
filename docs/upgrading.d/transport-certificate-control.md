## New compliance control `transport-certificate`: cleartext during the upgrade grace period shows as a deviation

The compliance control matrix (`GET /api/v1/compliance/controls`, `keyorix compliance controls`, the
Compliance page) gains one control, **Server transport certificate** (id `transport-certificate`,
area Cryptography). It judges the certificate the server itself presents, read from the live
certificate source, and it is separate from "Certificate expiry hygiene", which covers
certificate-typed secrets.

What you will see, by `server.certificates.source`:

| Source | Control |
|---|---|
| `private-ca`, `byo` | Pass with the algorithm and the expiry date; Gap when the certificate is expired or has under 7 days left, or when a name in `server.certificates.names` is not covered by its SANs. Between 7 and 30 days the control stays Pass and the detail says "renew soon". |
| `proxy` | Unknown, "TLS terminated at the proxy: the certificate is not observable by Keyorix". |
| `acme` | Unknown until the ACME source is served by this build. |
| not declared (legacy) | Pass or Gap on expiry; names are not checked because none are declared. Not configured when no listener serves TLS and every listener is on loopback. |

**Cleartext during the upgrade grace period.** A deployment upgraded from a release that allowed
cleartext on the network (see "Cleartext on the network is refused outside proxy mode") is still
allowed to start with a warning until it starts once without cleartext on the network, or reaches
release v0.100.0. While that is the case the control is a **Gap whose detail begins with
`DEVIATION (upgrade grace period, ends with release v0.100.0)`**, never a Pass, whatever the other
listener serves. The grace period ends with a release, not on a calendar date, so the detail names
the release. From release v0.100.0 such a start is refused, and a cleartext finding, if one is ever
reported, is a plain Gap with no grace wording.

**What to do:** nothing is required. To clear the deviation, turn TLS on (`server.certificates`), or
set `server.certificates.source: proxy` with `server.http.trusted_proxies` when a TLS-terminating
proxy is in front.

The crypto inventory (`GET /api/v1/compliance/crypto-inventory`, also as CBOM with `?format=cbom`)
lists the same certificate as the asset `tls.transport` (algorithm, key size, not-after) for the
`private-ca` and `byo` sources, in place of the per-listener entries read from `cert_file`, which
are not what those sources serve. It never contains a private key or a fingerprint.
