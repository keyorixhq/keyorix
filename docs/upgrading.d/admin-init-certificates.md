## `admin init` asks how clients reach the server, and writes a private CA by default

**What changes.** For a config that `keyorix-server admin init` writes (ADR-126 §2.2), init no
longer generates a self-signed `certs/server.crt` and `certs/server.key`. It writes a
`server.certificates` block instead, and seeds `server.http.allowed_origins` and the
`webauthn.rp_id` / `rp_origins` from its names (passkeys stay off until `webauthn.enabled: true`;
an IP address is never a passkey identity, so an IP-only install seeds no `rp_id`).

- **On a terminal** init asks one question: only this machine, a LAN or air-gapped network (it
  asks the names and offers this machine's name and addresses, but never picks one for you), a
  proxy that does TLS (it asks the proxy addresses), or your organisation's certificate (it asks
  the files and checks them now). The public-internet (ACME) answer is refused until the server
  can obtain ACME certificates.
- **Without a terminal and without flags**, init writes `private-ca` for `localhost` on the
  loopback bind (the same reach as before) and prints how to add names. To choose without a
  terminal: `--certificates private-ca|byo|proxy`, `--name <dns-or-ip>` (repeatable),
  `--root-key export|discard`, `--root-key-export-path`, `--root-key-passphrase-file`,
  `--trusted-proxy`, `--byo-cert-file`, `--byo-key-file`, `--byo-ca-bundle-file`. There is no flag
  for the root-key passphrase: the server reads `KEYORIX_CA_ROOT_KEY_PASSPHRASE` (or `_FILE`).
- A LAN name sets `server.http.host: "0.0.0.0"` (TLS stays on); a proxy config binds `0.0.0.0` and
  answers only `trusted_proxies`.

**Needs your action.** A new default config has `root_key: export`, so the server refuses to start
until you give it a passphrase source and an export path on removable media, or set
`root_key: discard` (see the private-ca upgrade note). Scripts that ran `admin init --tls-dns-name
<name>` for a new config now get an error that names `--certificates private-ca --name <name>`.

**Unchanged.** An existing config is never changed by init (flags with one are refused).
`admin init --secure-files` for an orchestrator's config keeps generating the legacy self-signed
pair, except for a config that declares `server.certificates.source`, where it generates none
(the server supplies or validates the certificate). The container entrypoint gains
`KEYORIX_CERT_SOURCE` (with `KEYORIX_TLS_DNS_NAMES`, `KEYORIX_TRUSTED_PROXIES`,
`KEYORIX_CA_ROOT_KEY`, `KEYORIX_CA_ROOT_KEY_EXPORT_PATH` and the `KEYORIX_BYO_*` files): it writes
a new config with those options when none exists, and says so when one does.
