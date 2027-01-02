# ADR-126: TLS bootstrap: correct HTTPS for an unfamiliar on-prem or air-gapped install

**Status:** Accepted (2026-11-28). Andrei answered all 12 `NEEDS DECISION` items the same day; the
answers are recorded in the Decisions table at the end. The implementation PRs in §4 follow.
**Date:** 2026-11-28
**Origin:** The hosted demo box got HTTPS by hand (Andrei, 2026-11-28). A person who has never seen
Keyorix should get working, trusted, self-renewing HTTPS from the install alone, also on a LAN or
an air-gapped network where ACME cannot reach a public CA.
**Related:** [ADR-112](adr-112-secure-by-default-baseline.md) (secure baseline, upgrade grace),
[ADR-125](adr-125-certificate-issuing.md) (certificate issuing; built-in CA deferred),
[ADR-055](adr-055-certificate-expiry-monitoring.md) / [ADR-056](adr-056-certificate-hygiene-posture.md)
(certificate-typed secrets), [post-quantum-transport.md](demo/post-quantum-transport.md),
PR #4814 (merged 2026-11-28; `deploy/demo-lan`, a shell local CA for a demo box: the prototype of
`private-ca`; see "Relation to #4814" below).

## Non-negotiable invariants this ADR must not weaken

- **Fail closed.** A listener that cannot present a certificate valid for its configured names
  does not start; a rotated certificate that does not validate is not served.
- **No cleartext bearer tokens or secret values on a network** unless an explicit, posture-visible
  setting says a TLS-terminating proxy is in front.
- **INV-GRPC-pq-key-exchange** (`server/grpc/INVARIANTS.d/INV-GRPC-pq-key-exchange.md`): no new
  certificate source sets `tls.Config.CurvePreferences`.
- **INV-TLSRELOAD** (`internal/tlsreload/INVARIANTS.md`): a pair that fails to load never replaces
  the pair being served.
- **No silent change for existing installs** (ADR-112): an upgraded config keeps today's behaviour
  until the operator opts in, or until a grace period that the operator is told about ends.

## 1. Facts (verified on main at `36325a505`, 2026-11-28)

### 1.1 What non-dev `admin init` generates

- Only for a config that run wrote (`server/admin/init.go:124-127`) or with `--secure-files` for an
  existing config (`server/admin/init.go:223-237`, used by the container entrypoint,
  `server/entrypoint.sh:76-84`). `--dev` generates nothing (`init.go:124`).
- One **self-signed leaf**, not a CA: `x509.CreateCertificate(rand.Reader, tmpl, tmpl, ...)`, no
  `IsCA`, `KeyUsageDigitalSignature`, EKU `serverAuth` (`server/admin/init_secure.go:157-168`).
- Key: **ECDSA P-256** (`init_secure.go:136`), PKCS#8, written first (`init_secure.go:177-181`).
- SANs: DNS `localhost`, `os.Hostname()` if it is a valid label (`init_secure.go:144-147`), plus
  repeatable `--tls-dns-name` (`init_secure.go:148-156`, flag `init.go:81`). IPs: **only
  `127.0.0.1` and `::1`** (`init_secure.go:166`). There is no way to add the machine's LAN IP.
- Validity: **397 days** (`init_secure.go:45`), `NotBefore` backdated 5 minutes (`init_secure.go:160`).
  Refuses when the clock is implausible (`init_secure.go:130-134`, `internal/clockcheck`).
- Paths from the template: `certs/server.crt`, `certs/server.key` (`configs/keyorix.yaml.tpl:54-55`),
  both 0600 via `createPrivateFile` (`init_secure.go:179-184`, `226-234`). The same pair is reused for
  gRPC (`keyorix.yaml.tpl:104-105`; de-duplicated at `init_secure.go:61-68`).
- It prints `keyorix config set ca_file <cert>` / `KEYORIX_CA_FILE` (`init_secure.go:190-195`): the
  leaf itself is the trust anchor, so **every renewal means re-trusting every client**.
- **Nobody renews it.** `server/clock_warnings.go:17-19`: "The server does not renew a certificate
  itself." The only warning is a log line at start-up inside 30 days of expiry
  (`clock_warnings.go:36-57`); a server that runs for a year without a restart never logs it. The
  `keyorix_tls_certificate_not_after_timestamp_seconds` gauge exists
  (`internal/tlsmetrics/tlsmetrics.go:26-29`) but alerts only if someone scrapes and alerts on it.

### 1.2 What the server does with a non-loopback bind and TLS off

- Default bind is loopback: `DefaultBindHost = "127.0.0.1"` (`internal/config/config_server.go:102`).
- `checkTransportTLSPosture` (`server/startup_checks.go:43-83`) **does not look at the bind address
  at all**. TLS off on any listener: refuse only when `security.require_transport_tls` is true
  (`startup_checks.go:70-71`), otherwise a `WARNING` log line (`startup_checks.go:73-76`).
- The secure template sets `require_transport_tls: true` (`keyorix.yaml.tpl:201`).
  `server/config/production.yaml:82` sets it `false` on purpose (TLS at a reverse proxy,
  `production.yaml:36,48`). The `--dev` template binds `localhost` (`configs/dev.yaml:19`) with TLS
  off and the key absent, so editing it to `0.0.0.0` serves cleartext with one warning line.
- Posture mirrors the boot check: cleartext is a deviation only if `require_transport_tls` is set
  (`server/admin/posture.go:564-583`); otherwise informational, counted as
  `security.insecure_allow_cleartext_transport` (`internal/config/insecure_settings_registry.go:354-361`).
- **Docker default stack:** the backend runs TLS, but the nginx `web` container publishes
  **`8088:80` on every interface in cleartext** (`docker-compose.yml:177-178`); HTTPS only with the
  `tls` profile (Caddy on 80/443, `docker-compose.yml:303-305`). A server-side bind check cannot see
  this.

### 1.3 Built-in certificate sources

- Static files with **hot reload without restart**: `tlsreload.New` + `GetCertificate`
  (`server/tls_config.go:24,31`; gRPC `server/grpc/server.go:323,328`). Re-read at most every 30 s
  (`internal/tlsreload/tlsreload.go:35`), change detected by content digest, a broken pair keeps the
  old one (`tlsreload.go:1-16`).
- Built-in ACME for **HTTP only**: `autocert.Manager{Cache: DirCache, Prompt: AcceptTOS,
  HostPolicy: HostWhitelist}` (`server/tls_config.go:91-95`). No `DirectoryURL` is configurable, so
  it always talks to Let's Encrypt production, via TLS-ALPN-01 on the listener itself. gRPC refuses
  `auto_cert` (`config_server.go:304`, `480-481`); the air-gapped build refuses it
  (`internal/config/airgap_profile.go:24-26`, `docs/AIRGAP_RUNBOOK.md:31`).
- No client-certificate authentication on any listener (ADR-125 §"What Keyorix has today").

### 1.4 How the CLI verifies the server

- Go's default verification against the system roots, or a root pool built **only** from
  `ca_file` (curl `--cacert` semantics): `cli/internal/apiclient/ca_file.go:28-83`. It refuses a
  group/other-writable file, a file with a private key, or no certificate.
- Precedence `--ca-file` > `KEYORIX_CA_FILE` > stored `ca_file` (`cli/cmd/client.go:115`).
- `login` checks TLS trust **before** asking for the password (`cli/cmd/login.go:75-84`) and stores
  the CA path it used (`login.go:132-140`). On a verification error it prints a hint to set
  `ca_file` (`login.go:409`).
- **No TOFU, no fingerprint, no pinning** anywhere in `cli/` (only release-bundle key pinning,
  `cli/cmd/bundle.go:38-41`). No `InsecureSkipVerify` in `cli/`.
- `keyorix doctor` already does a verifying handshake and reports chain, expiry, TLS version and
  key-exchange group (`cli/internal/apiclient/tlsinspect.go:56-123`).

### 1.5 Posture and compliance

- `admin validate --posture` has **no certificate check** (no expiry, SAN or chain): TLS posture is
  on/off and `tls_mode` only (`server/admin/posture.go:564-583`).
- The Compliance control **"Certificate expiry hygiene"** (`internal/core/control_framework.go:213-217`)
  is about **certificate-typed secrets** (ADR-055/056), not the server's own certificate. Its
  "not configured" means the ADR-055 scan is off or there are no such secrets
  (`control_framework.go:343-373`, `internal/core/compliance_posture.go:281-289`).
- The crypto inventory already lists each enabled TLS listener's certificate
  (`server/http/handlers/crypto_inventory.go:136-144`, `internal/cryptoinventory/cert.go`).

### 1.6 Docs, demo and hosted demo

- `docs/SELF_HOSTING.md:773-797`: the `tls` profile (Caddy, ACME, public DNS, ports 80/443); for
  `localhost` Caddy's internal CA, whose root the operator copies out by hand for the CLI.
- `docs/SELF_HOSTING.md:1032-1062` (single binary / air-gapped): "point `server.http.tls` at a
  CA-issued one for production" and nothing more.
- `docs/demo/GOLDEN-PATH.md:408-427`: the self-signed leaf as `ca_file`, `curl --cacert`.
- `deploy/demo-hosted/Caddyfile.demo:1-20`: Caddy + Let's Encrypt, staging for rehearsal.
- `docs/CONFIGURATION.md:228-237`: which side verifies what (`tls.cert_file` vs CLI `ca_file`).

### 1.7 Why a newcomer fails today

1. **Wrong name:** the SANs are a guess (`os.Hostname()`, often a short name) and never the LAN IP
   (§1.1), while clients type an FQDN or an IP.
2. **No trust path:** the trust anchor is the leaf; there is nothing to install once and keep.
3. **Silent expiry:** 397 days, no renewal, one log line at a start that may never happen (§1.1).
4. **Cleartext by accident:** the Docker default publishes cleartext on the LAN (§1.2); a dev
  config on `0.0.0.0` only warns.

## Relation to #4814 (demo-lan)

`deploy/demo-lan` (merged in #4814, `docs/demo/LAN-TLS.md`) is a shell-script local CA for a demo
box: a 10-year CA, a 820-day leaf (under the 825-day cap of Apple and Chrome), renewed by a root
timer when fewer than 30 days are left, with the CA key on disk readable by root only. Those
numbers are a **demo-box exception, not the product default**. The product default is this ADR's:
leaf 90 days renewed 30 days before expiry in-process, CA 5 years, CA key encrypted under the DEK
(decision 1). No code change follows for #4814; when `private-ca` ships, the demo box may move to
it, and until then the two do not share code or lifetimes.

## 2. Decision

One identity per server, chosen once, declared in config, applied to both listeners, checked at
start, renewed in-process, visible in posture, compliance and audit.

### 2.1 Config shape

A new block, separate from the existing per-listener `tls_mode` (TLS version policy, ADR-112 §3),
whose name it must not reuse:

```yaml
server:
  certificates:
    source: private-ca        # acme | private-ca | byo | proxy ; absent = legacy (today's behaviour)
    names:                    # what clients type; DNS names and IP literals
      - keyorix.lab.example
      - 10.20.0.5
    private_ca:
      leaf_lifetime: 90d
      renew_before: 30d
      ca_lifetime: 5y
      root_key: export         # export (default) | discard (explicit opt-in); see 2.3
      root_key_export_path: "" # export: where the encrypted root key is written (removable media)
      root_key_passphrase_file: "" # export without a TTY: file holding the passphrase (0600); or env
                               # KEYORIX_CA_ROOT_KEY_PASSPHRASE. Never a command-line argument.
      export_ca_file: ""       # optional public copy of the root (0644), e.g. for nginx/Caddy
    acme:
      directory_url: ""        # empty = Let's Encrypt; set for an internal ACME CA (step-ca, ...)
      email: ""
      eab_key_id_file: ""      # external account binding, when the CA needs it
    byo:
      cert_file: certs/server.crt
      key_file: certs/server.key
      ca_bundle_file: ""       # chain to validate against; empty = system roots
```

`server.certificates.names` is the single source of truth for the server's names. It also seeds
`webauthn.rp_id` / `rp_origins` and `server.http.allowed_origins` at init (`internal/config/config_webauthn.go:53-64`
already ties origins to the host): a passkey is bound to the RP ID, so renaming the server later
breaks passkeys, and the install question is the moment to get the name right.

**Legacy (key absent)** = exactly today: `http.tls`/`grpc.tls` files with hot reload, or
`auto_cert`. Posture reports it as "certificate source not declared" (informational in release N,
see 2.8).

### 2.2 Mode selection at install

`keyorix-server admin init` on a TTY asks one question and only the follow-ups the answer needs:

```
How will clients reach this server?
  1) Only from this machine                         -> private-ca, names: localhost
  2) On a LAN or air-gapped network (name or IP)    -> private-ca, asks names; offers the FQDN and
                                                       the addresses of non-loopback interfaces, and
                                                       sets server.http.host to match
  3) From the internet at a public domain           -> acme, asks domain and e-mail
                                                       (absent in the air-gapped build)
  4) Through a load balancer or proxy that does TLS -> proxy, asks the proxy addresses
  5) With a certificate from my organisation's CA   -> byo, asks the paths and validates them now
```

Non-interactive: `--certificates <mode> --name <dns-or-ip>...` (plus mode flags). Without a TTY and
without flags, init picks **private-ca with `localhost` names and the loopback bind** (the same
reach as today's config, which binds 127.0.0.1) and prints one line saying how to add names. The
container entrypoint keeps `KEYORIX_TLS_DNS_NAMES` and gains `KEYORIX_CERT_SOURCE`.

Because `root_key` defaults to `export` (2.3), that no-flag config also needs a passphrase source
and an export path before the server can create its CA; init writes `root_key: export`, prints one
line saying what to provide (or to opt in to `root_key: discard`), and the server refuses to start
until one of the two is done (fail closed, 2.3). An unattended Docker or CI install therefore sets
the passphrase source (`KEYORIX_CA_ROOT_KEY_PASSPHRASE` or a mounted file) and the export path, or
explicitly chooses `discard`; the entrypoint gains the matching variables.

The challenge to the brief's starting point: the question is really "**which names**", not "which
mode". Modes 1 and 2 are the same mechanism with different names, so the default for anything
not public is one mode, and the names are asked explicitly instead of guessed. A config whose
bind address is non-loopback but whose names are loopback-only is refused at start (2.7).

### 2.3 `private-ca`

**Shape.** Two levels, created at **first server start** (not by `admin init`: the CA keys are
encrypted with the DEK, which exists only after `admin encryption init`):

- **Root:** self-signed ECDSA P-256, `IsCA`, `MaxPathLen 1`, critical
  `nameConstraints` = exactly the configured `names` (decision 9: no permitted-domain-suffix
  option; IP names as /32 or /128) plus `localhost`, `127.0.0.1/32`, `::1/128`; `ca_lifetime`
  (default 5 years, decision 10). X.509 offers no narrower DNS form than a name: a `dNSName`
  constraint also matches subdomains of that name, so the leaf SANs, not the constraint, stay
  exact. A name outside the constraints (a rename, a new alias) needs `admin tls rotate-ca`.
- **Intermediate ("issuer"):** signed by the root, `MaxPathLen 0` (`MaxPathLenZero`), the same
  critical name constraints, EKU `serverAuth`, lifetime = the root's.
- **Leaf:** signed by the issuer, ECDSA P-256, SANs = `names` (+ loopback), EKU `serverAuth`,
  `leaf_lifetime` (default 90 days), `NotBefore` backdated 1 hour (skewed LAN clients), **no CRL
  distribution point and no AIA/OCSP URL** (an air-gapped client must never stall on a revocation
  fetch). Presented chain: leaf, issuer, root.

Why two levels: RFC 5280 does not require a verifier to apply constraints carried in a trust
anchor, so constraints on the root alone protect only some clients. Constraints on the
intermediate are processed by every RFC 5280 path validator. They only mean something if the root
key cannot mint a fresh, unconstrained intermediate, hence `root_key`:

- **`export` (default, decision 2):** the root key exists in memory only long enough to sign the
  issuer. It is written once, encrypted with a passphrase, to a path the operator names (removable
  media), and never kept on the box. The operator keeps that copy offline, as Vault, OpenBao and
  Infisical advise for a root. A stolen box yields the issuer key, which can sign only for the
  Keyorix names. Re-issuing the issuer later (`admin tls reissue-issuer --root-key <path>`) keeps
  the root and avoids re-trust.
- **`discard` (explicit opt-in):** the same, but the key is zeroed and never written anywhere. Cost:
  replacing the issuer means a new root (re-trust). For installs with no removable media and no
  wish to keep a root copy; it must be written in config (`root_key: discard`), never implied.

**How the export works, with and without a TTY.** The CA is created at first start (below), so that
is when the export happens. The passphrase and the path come from one of:

1. **A TTY:** the server prompts for the export path (if `root_key_export_path` is empty) and for
   the passphrase twice, without echo.
2. **No TTY (service, container, CI):** the passphrase comes from the environment variable
   `KEYORIX_CA_ROOT_KEY_PASSPHRASE` or from `root_key_passphrase_file` (refused unless it is a
   regular file, 0600, owned by the server user, the same checks as the other secret files), and
   the path from `root_key_export_path`. **A passphrase is never accepted as a command-line
   argument** (it would show in `ps` and shell history).

The passphrase is read once, used to encrypt the root key, and never stored by Keyorix. The file is
written 0600 on the named path, refused when that path is inside the server's data directory, then
read back and decrypted to check it before the root key is zeroed and the CA row committed. **If no
passphrase source or no path is available, or the write or the read-back fails, the CA is not
created and the server refuses to start in `private-ca` mode** (fail closed; the message names
what to set, or `root_key: discard`). Only the replica that creates the CA needs the passphrase
source; a replica that finds the row already written does not (2.9).

The CA's purpose is **only the server's own listeners**. It has no API, issues nothing for anyone
else, and is not ADR-125 option B (a general CA), which stays deferred. A PR that exposes issuance
needs ADR-125's own threat model first.

**Key protection at rest.** The issuer key and the root and issuer certificates live in the
database (`tls_ca` table), the key encrypted under the existing encryption service (DEK, wrapped by
whatever `key_provider` the install uses: password, file, shamir, TPM, KMS), with an AAD bound to
the row. A database dump or backup alone cannot mint. Someone with the running process or the DEK
can, exactly as they can read every secret. The TPM provider is not a custody claim here (ADR-125
notes ADR-117 is Proposed). The leaf key never leaves process memory: it is generated at start or
renewal and not written anywhere.

**Creation, exactly once.** First start, under the existing key-initialisation lock: `INSERT ... ON
CONFLICT DO NOTHING`, then read back (the Postgres lesson in CLAUDE.md); a second replica uses the
row the first wrote. The server then prints to stdout and the log, on the box's own console:

```
Keyorix private CA created (names: keyorix.lab.example, 10.20.0.5)
  Root key        exported, encrypted, to /media/usb/keyorix-root.key: keep it offline, off this box
  CA fingerprint  SHA256:3f:9a:...:c1
  CA certificate  keyorix-server admin tls status --ca-pem > ca.pem
  CLI             keyorix login --server https://keyorix.lab.example:8080 --ca-fingerprint SHA256:3f9a...c1
  Trust it in browsers on each client:
    macOS    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem
    Windows  certutil -addstore -f Root ca.pem          (elevated prompt)
    Debian   sudo cp ca.pem /usr/local/share/ca-certificates/keyorix.crt && sudo update-ca-certificates
    RHEL     sudo trust anchor ca.pem
    Firefox  uses its own store unless security.enterprise_roots.enabled; import it there
```

`keyorix-server admin tls status` prints the same block at any time, offline, from the database.
Keyorix prints these commands and never runs them on a client.

**Leaf renewal without restart.** A new certificate source next to `tlsreload` that implements
`GetCertificate` from an in-memory `atomic.Pointer[tls.Certificate]`. A ticker checks every hour;
when less than `renew_before` remains (or at start), it generates a key, signs, verifies the new
chain against the root for every name, **commits the `tls.leaf_issued` audit record**, then swaps
the pointer. A failed step keeps the current leaf, logs, raises the metric and retries next tick.
The 30-day margin is what makes audit-before-use safe: an audit outage delays renewal, it does not
cause a TLS outage until it has lasted 30 days. The source feeds `tlsmetrics.Wrap` like the other
two, so the existing gauge works unchanged, and it never sets `CurvePreferences`.

**CA rotation (as built: staged).** `admin tls rotate-ca --confirm` creates root R2 (exported or
discarded per `root_key`, the same passphrase rules) and issuer I2 while R1 is valid and stages
them: the server keeps serving leaves from I1, and `admin tls status --ca-pem` and
`export_ca_file` publish R1+R2 so clients can trust R2 before the switch. Browsers and OS stores
need R2 installed (printed as above). `rotate-ca --activate --confirm` switches: the server serves
leaves from I2 from its next start and R1's row is deleted. Every CLI re-pins manually with the
printed `keyorix login --ca-fingerprint` command (no trust-on-first-use).

~~`/.well-known/keyorix/ca.pem` serves R1+R2 for a transition window (default 30 days). The CLI
follows automatically only with a successor statement: I1 signs "R2 replaces R1, fingerprint X" and
the CLI, still trusting R1, verifies it and re-pins (PR-9, optional).~~ **Not built, not planned
(2026-12-25, decision D6 (a) of FABLE-INFOSEC-SUPPLY-1):** no well-known CA endpoint, no transition
window timer and no successor statement. The staged flow above is the stricter one: the overlap
lasts exactly as long as the operator leaves R2 staged, and a successor statement would be signed by
an issuer key that lives on the server, so it would add nothing against a compromised box.

**CA expiry notice (built, INFOSEC-CA-EXPIRY-NOTICE-1).** The CA's end is the earlier of its root's
and its issuer's end. From 180 days before it, `admin validate --posture` reports a
`tls-certificate` deviation and the running server logs a warning once a day, both naming the date;
the log line at most 90 days before the issuer's end ("the server certificate cannot outlive it")
stays. At the end the server refuses to start in `private-ca` mode, and the refusal says the CA
expired and on which date. ~~compliance, metric~~ Not built: no metric and no compliance control
for the CA's end.

**Compromise.** If the box is compromised, the attacker holds the issuer key and can impersonate
**only the Keyorix names** for the rest of the issuer's lifetime. There is no usable revocation for
a private root on air-gapped clients, so the response is `admin tls rotate-ca --compromised` (a
staged CA is deleted too, and R1 is no longer published by `admin tls status --ca-pem` or
`export_ca_file`),
plus removing R1 from every client store. CLIs pinned to R1 then refuse the server and say why.
The ADR does not claim more than this.

### 2.4 First CLI login: no TOFU, and the threat model

**The window.** On first contact the CLI cannot tell the real CA from one an on-path attacker
presents. If the user accepts the attacker's CA, the next thing the CLI sends is the username and
password (and a TOTP code, which a live relay can use at once). So the CLI must settle trust
before any credential is sent, which `login` already does (`login.go:75-84`). Decision 3: the
settlement is never a prompt. **There is no trust-on-first-use path anywhere in the CLI**: no
"trust this CA? (yes/no)" question on a TTY or off it, no flag or setting that accepts an unknown
CA. An attacker can therefore win the window only by getting the admin's fingerprint or CA file
wrong, not by a user typing `yes`.

**The two documented paths:**

1. **Out-of-band fingerprint** (`keyorix login --ca-fingerprint SHA256:...` on the CLI login
   command, also `KEYORIX_CA_FINGERPRINT`): the kubeadm `--discovery-token-ca-cert-hash` model. The
   CLI fetches the chain in the handshake, checks that the root in it has this fingerprint and that
   the chain verifies for the host, then pins it. No prompt, no window. The install banner prints
   this exact command, so the admin pastes it into onboarding instructions.
2. **A CA file distributed by the organisation** (`ca_file`, today: `--ca-file`,
   `KEYORIX_CA_FILE` or the stored setting), or MDM installing the root in the OS store.

With neither, a server whose CA the machine does not trust is refused, before any credential
prompt, and the error says how to use path 1 or 2 (it prints the fingerprint it saw only as a
diagnostic, never with an "accept" option).

**Pinning** (path 1) writes the root PEM to the CLI's config directory (0600, the same checks
`LoadCAPool` applies) and sets `ca_file` to it, so every existing code path verifies against it. A
pinned server whose chain no longer verifies is a hard error, SSH style ("the server's CA changed:
this is either a CA rotation or an attack; compare..."), with no "accept anyway" prompt. The pin is
the root CA, never the leaf, so leaf renewal is invisible to clients.

The CLI takes the root from the TLS handshake (the server sends it in the chain), not from an
unauthenticated HTTP fetch, so the fingerprint path adds no "skip verification" request path.
The CA file for humans and for browsers' "download, then install" step comes from
`admin tls status --ca-pem` or `export_ca_file` (~~`/.well-known/keyorix/ca.pem`~~: not built, not
planned, 2026-12-25, D6 (a)); its integrity comes only from the fingerprint comparison.

### 2.5 `byo` (enterprise PKI)

At start and on every hot reload, the pair is validated in full, and a failure refuses the start
(or keeps the previous pair on reload, per INV-TLSRELOAD, with a `tls.reload_rejected` audit event):

- key matches the certificate; RSA >= 2048 or ECDSA P-256/P-384 or Ed25519;
- chain verifies to `ca_bundle_file` (or the system roots) with EKU `serverAuth`;
- **every** entry of `server.certificates.names` is covered by the SANs (a CN-only certificate is
  refused, as Go clients refuse it);
- not expired and already valid, judged only on a plausible clock (`clockcheck.Plausible`): on an
  implausible clock it warns and starts, keeping the edge-device behaviour of
  `clock_warnings.go:21-26`;
- less than 30 days left: start, but posture deviation, compliance gap and a log line every day.

`byo` is the recommended mode for organisations with a PKI: no new root of trust on their clients.

### 2.6 `acme`

- Built-in `autocert` gains `directory_url`, `email` and external account binding, so an **internal
  ACME CA** (step-ca, an enterprise ACME endpoint) works on an air-gapped network. The air-gapped
  build keeps refusing the public directories (Let's Encrypt, ZeroSSL by URL) at config validation
  and accepts an explicit internal `directory_url` (ADR-125 design point 7).
- The autocert cache moves to a database-backed `autocert.Cache` (encrypted like 2.3) so that
  replicas share one certificate and do not each hit the CA's rate limits.
- ACME on gRPC stays refused unless the same source feeds both listeners (one identity).
- `acme` needs the listener reachable on 443 (TLS-ALPN-01) or a port-80 helper (HTTP-01). For
  Docker the documented path stays Caddy (`tls` profile), which already does this.

### 2.7 `proxy`, and the cleartext rule

**Enforced rule (replaces "warn unless `require_transport_tls`"):** a listener **without TLS on a
non-loopback address** refuses to start, unless `source: proxy`. In `proxy` mode:

- `server.http.trusted_proxies` must be non-empty (start refused otherwise);
- the cleartext listener **answers only TCP peers in `trusted_proxies`** (and loopback, for health
  checks); any other peer gets the connection closed and a counted, logged refusal. This is what
  makes "the server is on a private network only" an enforced property: in a container the bind
  address is always `0.0.0.0`, so checking the bind address alone would prove nothing;
- posture shows "TLS terminated at proxy: certificate not observable by Keyorix".

Also refused at start in every mode: a non-loopback bind whose `names` are loopback-only (the
"wrong name" failure caught before a client sees it).

The Docker default stack changes in the same series: `8088` is published on `127.0.0.1` only, and
the LAN path is the `tls` profile or `private-ca` served by the backend through the web container
(PR-8). The Helm chart is out of this ADR's PRs (PROD-HELM-1 owns `deploy/helm`); it needs the same
review.

### 2.8 Upgrade path (no surprise breakage)

- An existing config without `server.certificates` keeps today's behaviour in release N:
  `tls.cert_file` files with hot reload, or `auto_cert`. Posture adds the informational line
  "certificate source not declared" and the new certificate checks (expiry, SANs vs host) as
  informational only.
- The cleartext rule (2.7) for an **upgraded** config follows the ADR-112 grace pattern
  (`EnableFilePermissionCheckUpgradeGrace`): release N warns at every start, reports a posture
  deviation and a compliance gap; release N+2 refuses. A config that explicitly writes
  `require_transport_tls: false` (the `production.yaml` proxy topology) is told to set
  `source: proxy` and `trusted_proxies`. Fresh installs are enforced from their first start.
- `keyorix-server admin tls migrate --to private-ca|byo|proxy|acme` writes the block, prints what
  each client must do (for private-ca: trust the new root once; the old self-signed leaf stops
  being presented), and is recorded in the audit chain.
- The existing `certs/server.crt` from init is never deleted by migration.

### 2.9 HA / multi-node

- `private-ca`: CA rows are shared through PostgreSQL, encrypted under the DEK that every replica
  already shares (`docs/SELF_HOSTING.md` "Running more than one replica"). **Each replica issues
  its own leaf** from the issuer key; no leaf key is ever distributed. Leaves carry the shared
  names (the load balancer's name) and may add a per-node name. Rotation is a row state
  (`pending`, `active`, `retiring`) picked up on the hourly tick. SQLite is single-node by
  definition.
- `acme`: database-backed autocert cache (2.6), so one certificate is shared.
- `byo`: the operator places the same files on every node; `admin diagnose` on each node reports
  the fingerprint so a mismatch is visible.
- `proxy`: nothing changes; `trusted_proxies` must list every balancer address.
- A balancer doing TLS passthrough sees the replicas' leaves, all chained to the same root.

### 2.10 Post-quantum interplay

- Key exchange stays Go's default (`X25519MLKEM768` hybrid, `docs/demo/post-quantum-transport.md`):
  the new certificate sources only supply `GetCertificate` and never set `CurvePreferences`
  (INV-GRPC-pq-key-exchange; the existing guard tests are extended to the new sources).
- Certificates stay classical (ECDSA P-256). This protects recorded traffic against later
  decryption, not authentication against a future quantum attacker. Post-quantum signatures in
  X.509 for TLS are not supported by the clients that matter at the time of writing; that must be
  re-checked before `private-ca` ships.
- CA rotation (2.3) is the migration path to post-quantum or composite certificates; the 5-year
  default CA lifetime is chosen so a rotation happens anyway well within that horizon.
- `keyorix doctor` already reports the negotiated group (`tlsinspect.go:39-44`); `admin tls status`
  adds the certificate algorithm so the two are never confused.

### 2.11 Diagnostics in plain words

No third command. `keyorix-server admin diagnose` gains a `tls` section and `keyorix doctor`'s
existing `tls` check gains explanations. Both say what is wrong and what to type, for example:

- "The certificate is for `keyorix.lab.example`, `localhost`; you connected to `10.20.0.5`. Use
  `https://keyorix.lab.example:8080`, or add the address: `keyorix-server admin tls names add 10.20.0.5`."
- "The server listens on 0.0.0.0 but its certificate names only localhost: clients on the network
  will get a name error."
- "This CA is not trusted on this machine. Its fingerprint is SHA256:... ; compare it with the
  server console, then run ..."
- "The certificate expires in 12 days and source is byo: Keyorix cannot renew it; replace
  `certs/server.crt`, it is picked up within 30 s."

`admin tls names add` re-issues the leaf at once when the new name is inside the CA's name
constraints, and says that a CA rotation is needed when it is not.

### 2.12 Posture and Compliance

- `admin validate --posture`: deviations for an expired or less-than-7-day certificate, names not
  covered by the SANs, a non-loopback bind with loopback-only names, cleartext without `proxy`,
  CA within 180 days of expiry; informational for the source and the days left.
- **A new control, not the existing one.** "Certificate expiry hygiene" covers certificate-typed
  secrets (§1.5); folding the server's own certificate into it would let one healthy listener
  certificate turn an unscanned secret population into a pass (the #397 false-pass class that
  `certificateHygieneStatus` was written to prevent). A new control `transport-certificate`
  (Area Cryptography, the same framework references) reads the **certificate actually being
  served** (from the active source, not a re-read of a file, because private-ca and acme have no
  file): Pass with more than 30 days left and names covered; Gap when expired, less than 7 days,
  or names not covered; Unknown in `proxy` mode, with the detail "terminated at the proxy". The
  tile the demo shows as "not configured" today stays the secrets control and keeps meaning that.

### 2.13 Audit events

Recorded through the existing audit API (no change to the audit write path), actor `system` for
the server's own actions and `admin_cli` for `keyorix-server admin` commands
(`server/admin/admin.go:375-387`):

| Event | When | Content (never key material) |
|---|---|---|
| `tls.ca_created` | first start, private-ca | root and issuer fingerprints, name constraints, lifetimes, `root_key` mode |
| `tls.ca_rotated` | `admin tls rotate-ca` | old/new fingerprints, `compromised` flag |
| `tls.leaf_issued` | issue or renewal | serial, SANs, notAfter, replica id; committed before the leaf is served |
| `tls.leaf_renewal_failed` | renewal step failed | step, error class |
| `tls.cert_reloaded` | byo/legacy file change accepted | fingerprint, notAfter |
| `tls.reload_rejected` | byo file change refused | reason (SAN, chain, key mismatch, expired) |
| `tls.acme_certificate_obtained` | autocert cache write | domain, notAfter, directory host |
| `tls.source_changed` | `admin tls migrate` | old and new source |
| `tls.names_changed` | `admin tls names add/remove` | old and new names |

A start-up refusal cannot be audited (storage may be the reason); it is logged, and posture shows
it after the fix.

### 2.14 What each mode fails closed on

| Mode | Refuses to start | Keeps serving the old certificate | Never does |
|---|---|---|---|
| private-ca | implausible clock at CA or first leaf creation; `root_key: export` with no passphrase source or no export path and no TTY, or an export that cannot be written and read back (the CA is not created); CA row unreadable or undecryptable; issuer outside its own constraints; names outside the CA's constraints | renewal failed (sign, verify, audit) | write the leaf key to disk; write the root key anywhere except the operator's export file (never at all in `discard`); take a passphrase as an argument; serve a leaf that does not verify for every name |
| byo | key mismatch; chain does not verify; a name not covered; expired on a plausible clock; weak key | rotated pair fails any start check | serve a pair it would refuse at start |
| acme | air-gapped build with a public directory; no domains; domain not in `names` | renewal failed (autocert keeps the cached one) | fall back to a self-signed certificate |
| proxy | `trusted_proxies` empty | n/a | answer a non-proxy, non-loopback peer in cleartext |
| any | cleartext on a non-loopback bind outside proxy; non-loopback bind with loopback-only names | | offer or accept trust-on-first-use (there is no prompt); accept a changed pinned CA |

## 3. Test plan

Unit (default CI):
- CA and leaf templates: name constraints critical on root and issuer, `MaxPathLen` values, no CRL
  DP/AIA, SANs = names; a certificate for another name signed by the issuer fails Go verification;
  an unconstrained intermediate signed by the issuer is refused (`MaxPathLenZero`).
- Export mode (default): after creation the only copy of the root key is the export file; no DB
  column and no file in the data directory holds it (scan both); the export decrypts with the
  passphrase and not with another; an export path inside the data directory is refused.
- Export without a TTY: passphrase from the environment variable or a 0600 file works; a
  group/other-readable passphrase file is refused; no flag or argument accepts a passphrase; with
  no passphrase source, or no export path, or an unwritable path, the CA row is not created and
  the server refuses to start (`private-ca`), with a message naming what to set.
- Discard mode (explicit `root_key: discard` only): no file and no column holds the root key after
  creation (scan the DB row and the data directory); an absent `root_key` is `export`, never
  `discard`.
- Renewal: fake clock at `renew_before` ± 1 day; failure at each step (sign, verify, audit) keeps
  the old leaf; the pointer swap is race-free (`-race`, concurrent handshakes during renewal).
- Audit before use: a failing audit sink means the new leaf is never served.
- byo validator: table of bad pairs (wrong key, CN-only, missing SAN, expired with a plausible and an
  implausible clock, RSA 1024, wrong EKU), at start and on reload.
- Cleartext rule: matrix of bind (loopback, LAN IP, `0.0.0.0`, `::`) × TLS × source; proxy-mode
  peer filter refuses a non-proxy peer and accepts loopback.
- Fresh vs upgraded config: the grace path warns in N and refuses in N+2 (driven by the release
  constant, not the calendar: `guardrules`, `docs/guard-rollout-contract.md`).
- CLI: `--ca-fingerprint` match and mismatch; no TOFU: no prompt exists (on a TTY or off it) and a
  login with no fingerprint and no CA file for an untrusted CA is refused; a wrong fingerprint or
  a CA file that does not verify the server is refused; a changed pinned CA is a hard error; no
  credential prompt before trust is settled.
- PQ: the existing `TestPQTransport_*` / `TestCreateGRPCTLSConfig_DoesNotSetCurvePreferences` run
  against each new source.

Integration (native server, SQLite and kpg Postgres):
- Fresh `admin init --certificates private-ca --name <ip>`: server starts, `admin tls status` prints
  the fingerprint, `keyorix login --ca-fingerprint` works, `curl --cacert ca.pem` works for every
  name and fails for another name.
- Two replicas on one Postgres starting at once create exactly one CA (independent `*gorm.DB`
  connections, not a shared storage object) and each serves its own leaf.
- Renewal with `leaf_lifetime: 2m`, `renew_before: 1m` on a running server: new serial served
  without a restart.

Verifier matrix (pending e2e VM and manual browser runs): name-constraint enforcement and
chain building in Go, OpenSSL 3, curl, Chrome, Firefox, Safari/macOS, Windows CryptoAPI, Java,
Python requests; including the behaviour with the root-only constraints, to confirm the two-level
design is needed and sufficient. This matrix must pass before `private-ca` becomes the default.

**Amendment 2026-12-22 (verifier matrix, first run: INCOMPLETE, no FAIL).** Go, OpenSSL 3.5
and 4.1, curl, Java 27 and Python `ssl` ran against a real server and generated chains (66
rows); all 48 rows that decide the verdict passed. Layout B (constraints on the root only)
showed that the two-level design is needed: Java accepts a leaf outside constraints that only
the trust anchor carries, and rejects it once the issuer carries them. Chrome, Firefox,
Safari, Windows CryptoAPI, Python `requests` and macOS `security verify-cert` did not run, so
`private-ca` is not yet the default. Results, method and the list of what did not run:
[docs/operations/tls-verifier-matrix.md](operations/tls-verifier-matrix.md); rerun with
`scripts/tls-matrix/run.sh`.

**Amendment 2027-01-02 (default flipped; upgrade note `docs/upgrading.d/admin-init-default-private-ca.md`).** The Linux rerun of the verifier matrix
(E2E-VM-CATCHUP-2, evidence in #6530) passed 100 rows with no FAIL: Go, OpenSSL 3.5, curl,
Python `ssl` and `requests`, Chromium 159 and Firefox 159 all rejected every leaf outside the
name constraints; Java had already passed on 2026-12-22. Safari, macOS `security verify-cert`
and Windows CryptoAPI have still not run and stay on the matrix. With that, `admin init` with no
`--certificates` and no terminal now writes decision 4's default: `private-ca`, names
`localhost`, the loopback bind, `root_key: export` (the first start refuses until a passphrase
and export path are given). The terminal question no longer offers the self-signed certificate;
`--certificates self-signed` is the explicit, init-only way to write it (no
`server.certificates` block, `certs/server.crt`). Per 2.8 nothing else changed: an absent block
is still legacy and `admin init` never rewrites an existing config.

## 4. Implementation plan (PRs, each based on main, small)

| PR | Content | Size | Security path (Andrei's gate) |
|---|---|---|---|
| PR-1 | This ADR (docs only) | ~650 lines docs | no |
| PR-2 | `internal/localca`: pure package, CA/issuer/leaf templates, name constraints, verify helpers; no wiring | ~350 + tests | **yes** (crypto) |
| PR-3 | `server.certificates` config block, validation, `config.d` fragments; legacy = absent; no behaviour change | ~250 + tests | yes (config validation) |
| PR-4 | private-ca wiring: `tls_ca` table + encrypted storage, first-start creation under lock, root-key export (TTY prompt, env/file passphrase, fail closed without one) and `root_key: discard` opt-in, in-memory renewing `GetCertificate` source, audit events, banner, `admin tls status` | ~450 + tests | **yes** (keys, storage, TLS) |
| PR-5 | byo validator at start and on reload (extends tlsreload with a validate hook), posture checks, `admin diagnose` tls section | ~300 + tests | **yes** (TLS acceptance) |
| PR-6 | Cleartext rule + proxy-mode peer filter + upgrade grace; posture deviations | ~250 + tests | **yes** (transport, fail-closed defaults) |
| PR-7 | `admin init` question and flags, entrypoint env, names → webauthn/origins seeding | ~300 + tests | yes (init defaults) |
| PR-8 | Docker compose: 8088 on loopback, private-ca through the web container; SELF_HOSTING/AIRGAP docs via `upgrading.d` / `configuration.d` fragments | ~150 | yes (deployment default) |
| PR-9 | CLI: `--ca-fingerprint`, pin-as-ca_file, refusal when neither fingerprint nor CA file is given (no TOFU prompt), changed-CA hard error, doctor wording; ~~optional successor statement~~ (not built, not planned, 2026-12-25, D6 (a)) | ~350 + tests | **yes** (client trust) |
| PR-10 | `transport-certificate` compliance control + crypto inventory from the live source + web tile | ~250 + tests | no (read-only reporting) |
| PR-11 | acme: `directory_url`, EAB, DB-backed autocert cache, air-gapped public-directory refusal | ~300 + tests | **yes** |
| PR-12 | `admin tls rotate-ca` (prints R2's fingerprint and the `--ca-fingerprint` re-login command, since there is no TOFU re-pin), `reissue-issuer --root-key`, `names add/remove`, `migrate` | ~350 + tests | **yes** |

Order: 2 → 3 → 4 → (5, 6 in parallel) → 7 → 8, 9, 10; 11 and 12 after 4. PR-9 waits for CLI-UX-2
(owns `cli/`). PR-5 touches `server/tls_config.go` / `server/grpc/server.go`; check overlap with
HARDEN-HTTP-1 first. PR-3 and PR-7 touch `internal/config/config.go` (hot file): last commit, tiny.

## 5. Alternatives considered

- **Keep the self-signed leaf, just add names and renewal.** Rejected: every renewal would need
  every client to re-trust; this is the root of "no way for clients to trust it".
- **One-level constrained root, key kept online.** Simpler, but its constraints bind only verifiers
  that apply trust-anchor constraints, and a stolen box gives an unconstrained-intermediate minting
  key. Kept as the fallback if the verifier matrix shows root constraints are universally enforced.
- **`discard` as the default root-key mode** (this ADR's first recommendation). Rejected by
  decision 2: an offline exported root is what comparable products advise, and it keeps the
  no-re-trust issuer re-issue; `discard` remains as an explicit opt-in.
- **Ship Caddy (or step-ca) for every mode.** Good for Docker, wrong for the single binary and the
  air-gapped edge device, and it moves the CA key outside Keyorix's encryption and audit.
- **SSH-style TOFU, as the primary path or as a TTY fallback.** Rejected (decision 3; the first
  draft kept it as a TTY-only fallback): users accept prompts; the fingerprint-in-the-command path
  costs the admin one paste and has no window, and a CA file covers the rest.
- **Feed the server certificate into the existing certificate-hygiene control.** Rejected (2.12).
- **Refuse cleartext by bind address only.** Rejected: in a container the bind is always `0.0.0.0`;
  the peer filter in proxy mode is the enforceable property.

## 6. Security considerations

- Installing any CA on employee machines widens their trust; name constraints and the two-level
  design limit it to Keyorix's names, and `byo` avoids it. Docs must say so plainly.
- The issuer key is as safe as the DEK. After creation the box holds no root key: by default the
  only copy is the operator's passphrase-encrypted export, so no key that can sign an unconstrained
  CA is on the box (with the explicit `discard` opt-in, none exists anywhere). The export is then
  as safe as the media and the passphrase; losing both means a new root (re-trust), the same cost
  as `discard`. A passphrase source on the box (environment variable or file) must not be left in
  place after first start; it is only needed at creation and at `reissue-issuer`.
- No revocation is offered for the private CA; short leaves (90 days) and rotation are the controls,
  and no CRL/OCSP URL is advertised.
- TOFU's window is real, so there is none: first-login trust comes only from an out-of-band
  fingerprint or a CA file (2.4). The residual risk is an admin who distributes a wrong
  fingerprint or file; the banner and `admin tls status` print the exact command to avoid that.
- The proxy-mode peer filter depends on `trusted_proxies` being correct; a too-wide CIDR reopens
  cleartext to that range. Posture shows the ranges.
- Name and SAN parsing (`names`, `--name`) is an input-validation surface: exact-match, IDNA
  rejected or normalised, fuzzed like the other parsers.

## Decisions

Andrei answered all 12 items on 2026-11-28 (asks `adr126-*`, ref #4815). Ten took the option this
ADR recommended; two (root key, first-login trust) took another one, and the text above was
rewritten to match them. Andrei's note on every answer: "opinionated-security balance,
competitor-checked".

| # | Ask id | Choice | Meaning | Andrei's note |
|---|---|---|---|---|
| 1 | `adr126-ca-key-at-rest` | a | The issuer key is encrypted under the DEK in the database (not a 0600 file, not KMS/HSM-only) | none beyond the common note |
| 2 | `adr126-root-key-mode` | **c** | The root key is **exported** to removable media at creation and never kept on the box; `discard` stays as an explicit opt-in. **Reverses the Proposed text** (it recommended `discard`) | "offline/exported root by default, as Vault/OpenBao/Infisical docs advise" |
| 3 | `adr126-first-login-trust` | **b** | CLI first login trusts a CA only through `--ca-fingerprint` or a CA file (`ca_file`); **no TOFU anywhere**. **Reverses the Proposed text** (it recommended TOFU on a TTY) | none beyond the common note |
| 4 | `adr126-default-mode` | a | Fresh non-interactive `admin init` with no flags: `private-ca`, loopback names, loopback bind | none beyond the common note |
| 5 | `adr126-dev-cleartext-lan` | a | Plain HTTP with `--dev` on a non-loopback bind is refused; use `private-ca` for LAN demos | none beyond the common note |
| 6 | `adr126-cleartext-upgrade-grace` | a | Upgraded installs: the cleartext rule warns in release N and refuses in N+2 | none beyond the common note |
| 7 | `adr126-byo-expiry-at-start` | a | `byo`: refuse to start on an expired certificate when the clock is plausible, warn when it is implausible | none beyond the common note |
| 8 | `adr126-audit-before-leaf` | a | A renewed leaf is served only after its `tls.leaf_issued` audit record is committed (renewal waits) | none beyond the common note |
| 9 | `adr126-name-constraint-breadth` | a | CA name constraints are the exact configured names (a rename outside them needs a CA rotation) | none beyond the common note |
| 10 | `adr126-lifetimes` | a | Leaf 90 days, renew 30 days before expiry, CA 5 years (not #4814's 820-day leaf / 10-year CA) | none beyond the common note |
| 11 | `adr126-acme-path` | a | Single binary: built-in autocert with `directory_url` and EAB; Caddy stays the Docker path | none beyond the common note |
| 12 | `adr126-proxy-peer-filter` | a | Proxy mode enforces the peer filter: cleartext only to peers in `trusted_proxies` (and loopback) | none beyond the common note |

## Verification

(2026-12-26) This line predates the implementation: the private CA, staged rotation and the CA
expiry notice are enforced in code (`internal/privateca`, the ledger rows above). The facts in §1 were read on main at `36325a505`. Statements about
RFC 5280 trust-anchor constraint processing, browser and OS verifier behaviour, Firefox's store and
the per-OS trust commands are general knowledge and are to be confirmed by the verifier matrix (§3)
before `private-ca` ships (acceptance of the decisions does not wait for it).
