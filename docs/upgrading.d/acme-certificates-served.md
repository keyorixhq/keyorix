## ACME certificates are served (`server.certificates.source: acme`, schema epoch 12, DEK rotation protocol 4)

**What changes.** With `server.certificates.source: acme` the single-binary server obtains and
renews its own certificate from an ACME CA (ADR-126 §2.6): Let's Encrypt when
`server.certificates.acme.directory_url` is empty, or an internal ACME CA such as step-ca. Both
listeners serve it (one identity; gRPC with TLS serves the same certificate). For Docker the
documented path stays Caddy (the `tls` profile). Configs without the block, or with another
source, are unchanged.

- **Names.** The certificate covers exactly `server.certificates.names`: DNS names with a domain.
  An IP address, `localhost` or a single-label name is refused at start, and so is a legacy
  `server.http.tls.domains` entry that is not in `names`. `server.http.tls.auto_cert` must be off
  (source acme replaces it).
- **Challenge.** With `server.http.port: 443` the CA validates TLS-ALPN-01 on the HTTPS listener.
  On any other port the server binds an HTTP-01 helper on port 80 of `server.http.host`; it
  answers only `/.well-known/acme-challenge/` and redirects the rest to HTTPS. If it cannot bind
  port 80 the server refuses to start and says how to fix it. The start-up log names the active
  challenge.
- **Account binding.** For a CA that requires external account binding, set
  `KEYORIX_ACME_EAB_KEY_ID` and `KEYORIX_ACME_EAB_HMAC_KEY` (or their `_FILE` forms), or
  `server.certificates.acme.eab_key_id_file` and `eab_hmac_key_file`, never half in each place.
  The HMAC key file must be 0600 or 0400 and owned by the server user. Neither value is logged.
- **Air-gapped build.** An empty `directory_url` (Let's Encrypt) and the public ACME CAs (Let's
  Encrypt, ZeroSSL, Google Trust Services, Buypass, SSL.com, DigiCert, Sectigo) are refused at
  start; an internal `directory_url` is accepted. The internal CA's root must be trusted by the
  host's system store, because the server checks the directory's TLS certificate against it.
- **Failure behaviour.** The server never serves a self-signed certificate in place of the ACME
  one. Until the first certificate is obtained, HTTPS handshakes for the name fail, and the log
  says why on every retry (1 minute, backing off to 30). A failed renewal keeps the cached
  certificate (renewal starts a third of the certificate's lifetime before expiry, at most 30
  days: 30 days for a 90-day certificate, 8 hours for step-ca's default 24-hour one), and the log
  reports `RENEWAL OVERDUE` every hour until it succeeds. Each obtained certificate writes a `tls.acme_certificate_obtained`
  audit record (domain, notAfter, directory host) before it is stored or served.
- **Replicas.** The ACME account and certificates are kept in the database (new `acme_cache`
  table), encrypted under the DEK, so every replica serves the one certificate. Replicas take
  turns: one orders or renews and the others wait for its result, serving the still-valid cached
  certificate meanwhile (a replica started during another's renewal serves it at once). Source
  acme therefore needs encryption enabled.
- **`admin init`** answers "From the internet at a public domain" (option 3, or
  `--certificates acme --name <domain> [--acme-email] [--acme-directory-url]`) with this source,
  bound to `0.0.0.0:443`. **`admin tls status`** shows the directory host, the challenge and each
  certificate's expiry.

**Schema epoch 12.** The `acme_cache` table is additive. The compatibility floor stays at 3, so an
epoch-11 binary still starts against the database. It ignores the table and does not serve
source acme.

**DEK rotation protocol 4.** `admin encryption rotate` now also re-encrypts `acme_cache`. A
database served by this release records protocol 4, so an older admin binary (protocol 3) refuses
to rotate it rather than wiping the key the ACME entries are sealed under. Rotate with an admin
binary at least as new as the servers.

**Example: `demo.keyorix.com` on the public internet.** Point the DNS record of the domain at the
host and open port 443 to the internet. Then:

```
keyorix-server admin init --certificates acme --name demo.keyorix.com --acme-email ops@keyorix.com
sudo setcap cap_net_bind_service=+ep "$(command -v keyorix-server)"   # or run it as a service allowed to bind 443
keyorix-server
keyorix-server admin tls status
```

The written config contains:

```yaml
server:
  certificates:
    source: acme
    names:
      - "demo.keyorix.com"
    acme:
      email: "ops@keyorix.com"
  http:
    host: "0.0.0.0"
    port: "443"
```

To try it without Let's Encrypt's production rate limits, set
`directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory"` first; browsers do not
trust staging certificates. Switching `directory_url` back to production obtains a new
certificate: cache entries are kept per directory.
