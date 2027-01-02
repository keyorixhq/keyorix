# Get started: from download to a secret you read back

One path: **a single server binary, SQLite, no Docker, no compiler.** You end with a
running server, an admin you can log in as, and a secret you stored and read back. It is for
trying Keyorix on one machine. For a deployment you keep, see [Next steps](#next-steps).

**Coming from HashiCorp Vault?** Do steps 1 to 4 here (you need a running server and a login),
then follow [migrate-from-vault.md](migrate-from-vault.md): assess, dry run, migrate one
project, verify. What does and does not move is in
[specs/vault-migration-fidelity.md](specs/vault-migration-fidelity.md).

**What you need:** `curl`, a terminal, port 8080 free, and an authenticator app (any TOTP
app) on your phone: the admin account requires a second factor before secrets unlock.

**How long it takes.** A few minutes including downloads, plus the time you spend opening
the authenticator app and typing a code. Details and the earlier timing table: [quickstart-60s.md](operations/quickstart-60s.md).

Work in an empty directory: everything is created in it. The commands show macOS on Apple
silicon (`P=darwin_arm64`). For another platform set `P` to `darwin_amd64`, `linux_amd64` or
`linux_arm64`, and on Linux use `sha256sum -c --ignore-missing checksums.txt` instead of the
`shasum` line.

## 1. Get the binaries

```bash
P=darwin_arm64   # your platform
BASE=https://github.com/keyorixhq/keyorix/releases/latest/download
curl -fsSLO $BASE/keyorix-server_$P
curl -fsSLO $BASE/keyorix_$P
curl -fsSLO $BASE/checksums.txt
shasum -a 256 -c --ignore-missing checksums.txt   # both lines must say OK
mv keyorix-server_$P keyorix-server && mv keyorix_$P keyorix
chmod +x keyorix-server keyorix
```

To pin a release instead of taking the latest, replace `releases/latest/download` with
`releases/download/vX.Y.Z` (the [releases page](https://github.com/keyorixhq/keyorix/releases)
lists them). The steps below were run on v0.97.0; `admin generate-secrets` and `mfa enroll`
need v0.96.1 or later.

## 2. Initialise with SQLite

```bash
./keyorix-server admin generate-secrets
export KEYORIX_MASTER_PASSWORD_FILE=$PWD/secrets/master_password
export KEYORIX_BOOTSTRAP_TOKEN_FILE=$PWD/secrets/bootstrap_token
# The passphrase that encrypts the private CA's root key when the server first starts.
(umask 077; openssl rand -base64 32 > secrets/ca_root_key_passphrase)
export KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE=$PWD/secrets/ca_root_key_passphrase
# The encrypted root key goes to a new file outside this directory, for example on a USB stick.
./keyorix-server admin init --certificates private-ca --root-key-export-path /media/usb/keyorix-ca/keyorix-root.key
```

v0.97.0 has no `--certificates` flag ("unknown flag: --certificates"): run plain
`./keyorix-server admin init` there and skip the two `KEYORIX_CA_ROOT_KEY_PASSPHRASE` lines;
it writes a self-signed `certs/server.crt` instead, which step 4 trusts.

On v0.97.0 `admin init` shows no recovery key; you create it
with `rotate` below. Builds newer than v0.97.0 (releases after it, and `main`) end `admin init` on a terminal with the admin
recovery key screen: finish it before you paste the next lines, or they are read as answers to
it, and skip `rotate` below, which would replace that key. Then:

```bash
./keyorix-server admin encryption init
./keyorix-server admin migrate
# Writes the recovery key to a new file (pick a path outside this directory, for example a USB
# stick). Without --recovery-key-file the command needs a terminal and fails in a script or CI.
# Builds newer than v0.97.0 only: v0.97.0 fails with "unknown flag: --recovery-key-file".
./keyorix-server admin recovery-key rotate --recovery-key-file /media/usb/keyorix-recovery-key.txt
```

On v0.97.0 and earlier that flag does not exist. Run the plain command on a
terminal instead, and save the key it prints once:

```bash
./keyorix-server admin recovery-key rotate
```

`generate-secrets` writes the master passphrase, a bootstrap token and the admin password into
`secrets/` as `0600` files; nothing is typed or printed. **Back up `secrets/master_password`
offline: losing it makes every stored secret unreadable.** `rotate` shows the admin recovery
key once, on the terminal (with `--recovery-key-file` it writes the key to that file instead): have somewhere offline to save it before you run it. Newer builds
than v0.97.0 then clear the screen and ask you to type one group of the key back from your
saved copy, and refuse to print it without a terminal (add `--recovery-key-file <path>` or
`--recipient <age1pq1...>` for a script; the file must be outside this directory, for example
on a USB stick, or the command refuses with "is inside the server's data directory").
`admin init` writes `keyorix.yaml` and an empty SQLite database `keyorix.db`. It
generates no certificate: with `server.certificates.source: private-ca` the server creates a
private CA for `localhost` at its first start, writes the CA's root key, encrypted with the
passphrase, to the export path, and listens on the loopback address only. **Keep the
passphrase with the exported root key, offline**: together they are what reissues the CA.
Plain `admin init` with no flag and no terminal chooses the same (private-ca for localhost);
on a terminal it asks which clients connect, and answer 1 is this choice. Either way the
server refuses its first start (exit 78, naming the missing setting) until it has the
passphrase and `server.certificates.private_ca.root_key_export_path`, or
`root_key: discard`. To serve other hosts, add `--name <dns-or-ip>` (repeatable); see
[Self-hosting: TLS](SELF_HOSTING.md#7-tls) for the other sources.

## 3. Start the server

In a second terminal, in the same directory:

```bash
export KEYORIX_MASTER_PASSWORD_FILE=$PWD/secrets/master_password
export KEYORIX_BOOTSTRAP_TOKEN_FILE=$PWD/secrets/bootstrap_token
export KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE=$PWD/secrets/ca_root_key_passphrase
./keyorix-server
```

Leave it running. The server listens on `https://localhost:8080`. At the first start it
prints `Keyorix private CA created` with the CA fingerprint (`SHA256:...`) and where it wrote
the root key.

## 4. Create the admin and log in

Back in the first terminal. The CLI has to trust the server's private CA. Write its
certificate out and compare its fingerprint with the one the server printed:

```bash
./keyorix-server admin tls status --ca-pem > ca.pem
openssl x509 -in ca.pem -noout -fingerprint -sha256
export KEYORIX_CA_FILE=$PWD/ca.pem     # on v0.97.0: export KEYORIX_CA_FILE=$PWD/certs/server.crt
export KEYORIX_ADMIN_PASSWORD_FILE=$PWD/secrets/admin_password
export KEYORIX_PASSWORD_FILE=$PWD/secrets/admin_password
./keyorix system init --server https://localhost:8080 --admin-username admin --admin-email admin@keyorix.local
./keyorix login --server https://localhost:8080 --username admin
./keyorix mfa enroll      # add the printed secret to your authenticator app
./keyorix mfa activate    # asks for the app's 6-digit code; save the recovery codes it prints
```

`KEYORIX_PASSWORD_FILE` makes `login` and `mfa activate` read the admin password from the
file, so you do not copy it. `mfa enroll` prints an `otpauth://` link and the secret, not a
QR code: enter the secret by hand in the app (time-based, 6 digits). A code works once: if you
log in again right after `mfa activate`, wait for the app's next code. A session ends 12 hours
after login (`session.absolute_ttl` in the generated `keyorix.yaml`); run
`./keyorix login` again after that.

## 5. Store a secret and read it back

```bash
printf 'my first secret' > first.txt
./keyorix secret create --name first --from-file ./first.txt
rm first.txt
./keyorix secret get --name first --show-value
```

The last command prints `my first secret`. That is the first run. To check the install:

```bash
./keyorix doctor          # seven read-only checks; each failure names a next step
```

## If something stops you

- `invalid bootstrap token (HTTP 403)` from `system init`: `KEYORIX_BOOTSTRAP_TOKEN_FILE`
  must point at the same token file in both terminals. Check the server's terminal (step 3:
  it was started without the variable, so restart it) and the one you ran `system init` in.
- `cannot trust the TLS certificate of the Keyorix server` (exit code 6): `KEYORIX_CA_FILE`
  is not set in this terminal (step 4). `login` remembers it afterwards.
- The server refuses to start: stop it and run `./keyorix-server admin diagnose` in the
  server's terminal, with the two `export` lines.
- Everything the install keeps is in this directory. Before you rely on anything stored,
  stop the server (SQLite refuses a backup beside a running server) and take a backup of the
  database and the keys together, from this directory with `KEYORIX_MASTER_PASSWORD_FILE`
  exported (step 3):
  `./keyorix-server admin backup --output ../keyorix-backup.tar.gz`. Keep the archive off this
  host. To restore into an empty directory with the same config:
  `./keyorix-server admin restore --input ../keyorix-backup.tar.gz`
  (see [SELF_HOSTING.md](SELF_HOSTING.md) for the details).

## Next steps

You do not need any of this for a first run. Each line is one feature and where it lives.

| If you want | Go to |
|---|---|
| Move secrets in from Vault or OpenBao (also AWS, Azure, GCP) | [migrate-from-vault.md](migrate-from-vault.md), [migrate-from-cloud.md](migrate-from-cloud.md) |
| Import a `.env` or JSON file | [MIGRATION.md](MIGRATION.md) |
| Run it for a team: PostgreSQL, TLS front-end, backups, monitoring | [operations/pilot-install.md](operations/pilot-install.md), [SELF_HOSTING.md](SELF_HOSTING.md) |
| Web UI, API and PostgreSQL with Docker Compose | [README.md](../README.md#other-ways-to-install), [SELF_HOSTING.md](SELF_HOSTING.md) |
| Fetch secrets from your application | [sdks.md](sdks.md) |
| Sign in through your identity provider (OIDC) | [howto-sso-oidc.md](howto-sso-oidc.md), with your own CA: [operator/sso-private-ca.md](operator/sso-private-ca.md) |
| Sign in through your identity provider (SAML 2.0) | [saml-sso.md](saml-sso.md) |
| Seal the key-encryption key to the host TPM 2.0 | [CONFIGURATION.md](CONFIGURATION.md) (key providers) |
| Tamper-evident audit trail: checkpoints, anchors, offline verification | [compliance/OFFLINE-AUDIT-VERIFICATION.md](compliance/OFFLINE-AUDIT-VERIFICATION.md), [operations/pilot-install.md](operations/pilot-install.md#8-backups) |
| Add a colleague to a project, share a secret with them, or a token for CI | [howto-members-and-ci.md](howto-members-and-ci.md) |
| Deliver secrets into Kubernetes | [howto-enable-k8s-operator.md](howto-enable-k8s-operator.md), [k8s-operator.md](k8s-operator.md), [k8s-serviceaccount-auth.md](k8s-serviceaccount-auth.md) |
| Give an AI assistant read-only access to secrets | [howto-enable-mcp.md](howto-enable-mcp.md), [mcp.md](mcp.md) |
| Map controls to NIS2, DORA, ISO 27001, SOC 2 | [compliance/README.md](compliance/README.md) |
| Every configuration key | [CONFIGURATION.md](CONFIGURATION.md) |
| Install with an AI assistant, or on an air-gapped host | [../INSTALL-WITH-AI.md](../INSTALL-WITH-AI.md), [AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md) |
| Check and stage offline update bundles | [howto-enable-airgap-bundles.md](howto-enable-airgap-bundles.md) |
