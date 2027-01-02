# Keyorix

**Lightweight secrets management for teams that can't use SaaS.**

On-premise. Air-gapped ready. Single binary. No Vault admin required.

---

## Why Keyorix?

| | Vault | Doppler | Keyorix |
|---|---|---|---|
| On-premise | Yes | No | **Yes** |
| Air-gapped¹ | Yes | No | **Yes** |
| Simple ops | No | Yes | **Yes** |
| EU company | No | No | **Yes** |
| Open source | BSL | No | **AGPL** |
| Single binary | Yes | N/A | **Yes** |

¹ The core product needs no internet access. Optional integrations that delegate to
an external identity provider — OIDC machine-identity federation, SSO login — need
network reachability to that provider (which can itself live entirely inside a
private network with no internet egress). See [Configuration](docs/CONFIGURATION.md#oidc)
for what's required.

Vault is powerful but requires a dedicated admin. Doppler is simple but SaaS-only. Keyorix is both simple and runs entirely in your infrastructure.

---

## Get started

**Coming from Vault?** Start with [docs/migrate-from-vault.md](docs/migrate-from-vault.md):
assess your Vault, dry run, migrate one project, verify. What moves and what does not is
written down in [docs/specs/vault-migration-fidelity.md](docs/specs/vault-migration-fidelity.md);
read it before you plan a cutover.

**Everyone else:** [docs/getting-started.md](docs/getting-started.md) takes you from a download
to a secret you stored and read back, on one machine: a single server binary, SQLite, no Docker,
no compiler. The commands took about 11 seconds on one Mac (one run, v0.97.0); allow a few
minutes with you at the keyboard, because the admin account needs an authenticator app.

---

## Next steps

Everything else is optional for a first run. One line each, with where it lives:

- **Team install** (PostgreSQL, TLS front-end, backups, monitoring): [docs/operations/pilot-install.md](docs/operations/pilot-install.md)
- **SAML 2.0 single sign-on**: [docs/saml-sso.md](docs/saml-sso.md)
- **TPM-sealed key-encryption key**: [docs/CONFIGURATION.md](docs/CONFIGURATION.md) (key providers)
- **Tamper-evident audit trail** (checkpoints, anchors, offline verification): [docs/compliance/OFFLINE-AUDIT-VERIFICATION.md](docs/compliance/OFFLINE-AUDIT-VERIFICATION.md)
- **Kubernetes operator**: [docs/k8s-operator.md](docs/k8s-operator.md); pod login without a stored secret: [docs/k8s-serviceaccount-auth.md](docs/k8s-serviceaccount-auth.md)
- **MCP server for AI assistants** (read-only): [docs/mcp.md](docs/mcp.md)
- **Compliance mappings** (NIS2, DORA, ISO 27001, SOC 2): [docs/compliance/README.md](docs/compliance/README.md)
- **SDKs** for your application: [SDKs](#sdks) below

---

## Other ways to install

```bash
curl -L https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh
```

That installs the `keyorix` **CLI** only (Linux and macOS, amd64 and arm64). The server
(`keyorix-server`) is a separate release asset (`keyorix-server_<os>_<arch>` for
`linux`/`darwin` on `amd64`/`arm64`, plus a Linux-only `-airgap` variant, with
`checksums.txt`) — see [QUICK_START.md](QUICK_START.md#get-the-binaries) — or a
container image (`ghcr.io/keyorixhq/keyorix-server`).

Or build from source (Go only; no C toolchain, the SQLite driver is pure Go):

```bash
git clone https://github.com/keyorixhq/keyorix
cd keyorix && make install
```

To install a server with an AI assistant, without the assistant seeing a secret, follow [INSTALL-WITH-AI.md](INSTALL-WITH-AI.md).

---

### Docker Compose

**Self-host the full stack (web UI + API + PostgreSQL) with Docker Compose:**

```bash
git clone --branch v0.97.0 https://github.com/keyorixhq/keyorix.git && cd keyorix   # the compose file, .env.example and scripts/selfhost/ live in the repo; use a release tag, main can be ahead of the published images
cp .env.example .env
./scripts/selfhost/init-secrets.sh   # generates ./secrets/* (Docker secrets files); admin password is in ./secrets/admin_password
sudo chown root:"$(id -g)" secrets/* # the server trusts only secret files owned by root (docs/SELF_HOSTING.md §3)
docker compose up -d                 # open http://localhost:8088
```

See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) for production setup (TLS,
backups, upgrades, and the all-important encryption-key handling), and
[docs/CONFIGURATION.md](docs/CONFIGURATION.md) for the full `keyorix.yaml`
reference (encryption/KEK providers, MFA, WebAuthn, dynamic secrets, OIDC, …).
Running on edge or industrial devices, unattended or air-gapped sites:
[docs/edge-deployment.md](docs/edge-deployment.md).

**Or run just the server binary** (a config, encryption keys and a migrated database
first, written by `admin init`; the passphrase comes from a file or a prompt, not a
command line): the steps are in [docs/getting-started.md](docs/getting-started.md).
[QUICK_START.md](QUICK_START.md#initialise-the-server-host) has the full sequence,
including creating the first admin.

---

## Using the CLI

**Log in with the CLI:**

```bash
keyorix login --server https://localhost:8080 --ca-file certs/server.crt --username admin
# Password: (typed at the no-echo prompt)
```

(`certs/server.crt` is the self-signed certificate `keyorix-server admin init
--certificates self-signed` generated; for the default private-ca setup, save the
CA with `keyorix-server admin tls status --ca-pem` and pass that file instead.
`login` remembers the CA file for later commands.)

With an authenticator app enrolled, `login` prompts for a code after the
password (an unused recovery code works too).

**Create and use secrets** (passwords and values are prompted or read from a file, not passed as flags, because command-line arguments are visible via `ps` and saved in shell history):

```bash
keyorix secret create --name db-password --environment 3 --interactive   # value typed at a hidden prompt; 3 = production in the default project
keyorix run --env production --var DATABASE_URL=db-password -- node app.js
keyorix run --env production --var DATABASE_URL=db-password -- flask run
keyorix run --env production --var DATABASE_URL=db-password -- ./myapp
```

Secrets are injected as environment variables under the name YOU choose with
`--var NAME=secret-ref` (repeatable). The old behavior — auto-deriving the env
var name from the secret's own name (`db-password` becoming `DB_PASSWORD`) — is
still available via the deprecated `--derive-names` flag, but is no longer the
default: it let whoever names a secret also choose the env var it becomes.

---

## Migrate from Vault

```bash
# From Vault (Medusa YAML export)
keyorix secret import --file vault-export.yaml --format vault --project 1 --env 1

# From .env files
keyorix secret import --file .env --format dotenv --project 1 --env 1

# Preview before importing
keyorix secret import --file vault-export.yaml --format vault --project 1 --env 1 --dry-run
```

For a **live** Vault/OpenBao instance (rather than a static export file) —
including AWS/Azure/GCP secret managers — use `keyorix-migrate`, a separate
release binary (`keyorix-migrate_<os>_<arch>`) that connects directly and
imports over the Keyorix REST API. See
[docs/migrate-from-vault.md](docs/migrate-from-vault.md) (start there: its first
section is the shortest working path) and
[docs/migrate-from-cloud.md](docs/migrate-from-cloud.md). What moves and what does
not: [docs/specs/vault-migration-fidelity.md](docs/specs/vault-migration-fidelity.md).

---

## SDKs

Fetch secrets directly from your application at startup. Zero hardcoded credentials.
Go, Python, Node.js, and Java SDKs live together in
[keyorixhq/keyorix-sdks](https://github.com/keyorixhq/keyorix-sdks)
(`github.com/keyorixhq/keyorix-go` is archived — superseded by the `go/`
directory there). Recommended for an app running unattended: authenticate
with a machine identity token (`keyorix machine token issue <name|id> --name <label>`),
not a user's password — see [docs/sdks.md](docs/sdks.md) for the full
picture, including PATs, error handling, and TLS with a private CA.

**Go**
```bash
go get github.com/keyorixhq/keyorix-sdks/go
```
```go
client, err := keyorix.New("https://your-server:8443", os.Getenv("KEYORIX_TOKEN"))
if err != nil {
    log.Fatal(err)
}
dbPassword, err := client.GetSecretIn(ctx, "my-project", "production", "db-password")
if err != nil {
    log.Fatal(err)
}
```

**Python** (from PyPI)
```bash
pip install keyorix
```
```python
client = keyorix.Client("https://your-server:8443", os.environ["KEYORIX_TOKEN"])
db_password = client.get_secret_in("my-project", "production", "db-password")
```

**Node.js** (from source)
```bash
git clone https://github.com/keyorixhq/keyorix-sdks.git
npm pack ./keyorix-sdks/node
npm install ./keyorixhq-sdk-*.tgz
```
```javascript
const client = new keyorix.Client("https://your-server:8443", process.env.KEYORIX_TOKEN);
const dbPassword = await client.getSecretIn("my-project", "production", "db-password");
```

**Java** (from source, then add the `com.keyorix:keyorix-sdk:0.4.0`
dependency to your `pom.xml`)
```bash
git clone https://github.com/keyorixhq/keyorix-sdks.git
mvn -f keyorix-sdks/java install -DskipTests
```
```java
KeyorixClient client = Keyorix.newClient("https://your-server:8443", System.getenv("KEYORIX_TOKEN"));
String dbPassword = client.getSecretIn("my-project", "production", "db-password");
```

**The npm and Maven packages are not published yet.** `npm install @keyorixhq/sdk`
and the `com.keyorix:keyorix-sdk` Maven dependency do not resolve from a
registry today, so don't install those names from one; Node.js and Java install
from source as shown. Go (`go get`) and Python (`pip install keyorix`, PyPI)
install from a registry. Each install command above was run in a clean
directory and then read a secret from a server built from `main`.

Each language's `examples/petstore/` directory in
[keyorix-sdks](https://github.com/keyorixhq/keyorix-sdks) has a full
working demo with Docker Compose. Release tags: `go/v0.3.0` and
`python/v0.4.0` — see that repo's own `COMPATIBILITY.md` for the
current verified-compatible state.

---

## Core Features

**Secrets management**
- Create, read, update, delete secrets with full versioning
- Environment separation: development, staging, production
- Secret sharing between users and groups

**Access control**
- Role-based access control (RBAC)
- Group-based permissions
- Service tokens for CI/CD and automation
- Kubernetes ServiceAccount authentication — a pod authenticates with its own projected
  token, no stored Keyorix secret ([guide](docs/k8s-serviceaccount-auth.md))
- Dynamic secrets — on-demand credential generation with TTL
  ([PostgreSQL guide](docs/dynamic-secrets-postgresql.md))

**Audit and compliance**
- Every access logged: who, what, when, from where
- Two audit layers: `audit_events` and `secret_access_logs`
- NIS2 / DORA alignment for European compliance requirements
- Dashboard expiry alerts for secrets approaching rotation deadlines
- ML-based access anomaly detection and alerting

**Developer experience**
- `keyorix run` — inject secrets into any process
- `keyorix secret import` — migrate from Vault, .env files, JSON
- `keyorix login` — single command server authentication
- MCP server for AI-assistant integration — read-only (`keyorix_get_secret`,
  `keyorix_list_secrets`), no write/rotate/delete tools (ADR-061)
- Web dashboard for teams who prefer a UI

---

## Architecture

Two binaries: a thin `keyorix` CLI that only ever talks REST to a server, and the
`keyorix-server` binary itself (HTTP REST on port 8080 by default; a partial gRPC
surface on port 9090, off unless `server.grpc.enabled`). A server built with `make build-ui` serves the web UI on the HTTP port;
the Docker Compose stack publishes it on 8088. The CLI has no local database mode and cannot bypass the server's own
authorization/audit — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full
picture, including `keyorix-server admin`'s offline, host-side operations (recover a
locked-out admin, offline backup/restore, independent audit-chain verification).

SQLite for development and small teams. PostgreSQL for production.

Air-gapped deployment: copy the `keyorix-server` binary and run — no internet required,
and an air-gapped build profile excludes every cloud-SDK dependency entirely (see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#full-vs-air-gapped-build-profiles)).
(Optional features that delegate to an external identity provider — OIDC federation, SSO
login — need network reachability to that provider; see
[Configuration](docs/CONFIGURATION.md#oidc).)

---

## Security

- AES-256-GCM encryption for all secret values
- Envelope encryption: passphrase → PBKDF2 → KEK (memory only) → wrapped DEK
- Constant-time token comparison (timing attack prevention)
- Secrets never logged or exposed in error messages

Security issues: security@keyorix.com

---

## License

AGPL-3.0. Commercial licensing available for enterprise deployments.

Contact: hello@keyorix.com

---

## About

Built by Andrei Beshkov, ex-Microsoft Security PM, Valencia, Spain.

Keyorix SL — your data stays in your infrastructure.
