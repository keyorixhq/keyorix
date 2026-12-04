## `admin init` can choose how clients reach the server (opt-in; the default is unchanged)

**What changes.** `keyorix-server admin init` (ADR-126 §2.2) can write a `server.certificates`
block for a new config instead of the self-signed certificate. This is opt-in in this release:
**the default does not change.** Without a terminal and without `--certificates`, init writes the
same secure baseline as before, with a self-signed `certs/server.crt` and `certs/server.key`, and
prints a short note on how to choose another source. `private-ca` stays opt-in until the verifier
matrix of ADR-126 §3 (e2e VM and browsers) has passed.

- **On a terminal** init asks one question. Answer `0` keeps the self-signed certificate, the
  default in this release (the README, QUICK_START and quickstart-60s steps need that answer).
  The other answers are: only this machine, a LAN or air-gapped network (it
  asks the names and offers this machine's name and addresses, but never picks one for you), a
  proxy that does TLS (it asks the proxy addresses), or your organisation's certificate (it asks
  the files and checks them now). The public-internet (ACME) answer is refused until the server
  can obtain ACME certificates. `--tls-dns-name` alone skips the question and keeps the
  self-signed certificate.
- **To choose without a terminal**: `--certificates private-ca|byo|proxy`, `--name <dns-or-ip>`
  (repeatable), `--root-key export|discard`, `--root-key-export-path`,
  `--root-key-passphrase-file` (both absolute paths), `--trusted-proxy`, `--byo-cert-file`,
  `--byo-key-file`, `--byo-ca-bundle-file`. There is no flag for the root-key passphrase: the
  server reads `KEYORIX_CA_ROOT_KEY_PASSPHRASE` (or `_FILE`). With `private-ca` and the default
  `root_key: export` the server refuses to start until it has a passphrase source and an export
  path on removable media, or `root_key: discard` is set.
- A chosen source seeds `server.http.allowed_origins` and `webauthn.rp_id` / `rp_origins` from the
  names (passkeys stay off until `webauthn.enabled: true`; an IP address is never a passkey
  identity). The seeded origins carry port 8080: change them too if you change
  `server.http.port`. A LAN name sets `server.http.host: "0.0.0.0"` (TLS stays on); a proxy config
  binds `0.0.0.0` and answers only `trusted_proxies`.
- Refused, writing nothing: a wildcard or unparsable name, a missing answer, `acme`, a `byo` pair
  the server would not serve, `--certificates` (or its companions) together with `--dev`,
  `--secure-files` or an existing config, and `--tls-dns-name` together with `--certificates`.

**Unchanged.** Existing scripts that run `admin init` without flags, or with `--tls-dns-name`,
get the same config and certificate files as before; no action is needed. A person who runs a
bare `admin init` at a terminal now sees the question above and answers `0` for the same result.
An existing config is
never changed by init. `admin init --secure-files` keeps generating the self-signed pair, except
for a config that declares `server.certificates.source`, where it generates none (the server
supplies or validates the certificate). The container entrypoint gains an opt-in
`KEYORIX_CERT_SOURCE` (with `KEYORIX_TLS_DNS_NAMES`, `KEYORIX_TRUSTED_PROXIES`,
`KEYORIX_CA_ROOT_KEY`, `KEYORIX_CA_ROOT_KEY_EXPORT_PATH` and the `KEYORIX_BYO_*` files): when set,
it writes a new config with those options if none exists, and says so when one does. Without it
the entrypoint behaves as before.
