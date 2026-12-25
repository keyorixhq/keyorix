# Demo guide and talk track

How to run the Keyorix demo and what to say. Two ways to bring it up, one seed, one set of
scenario scripts.

| | Command | Needs | Verified |
|---|---|---|---|
| Native (host binaries) | `scripts/demo/native-up.sh` | Go, python3, openssl; `pnpm` for the web UI | SQLite and PostgreSQL |
| Container (air-gapped image) | `scripts/demo/up.sh` (https, its own private CA) | Docker | not re-run in this change (pending e2e VM) |

Both seed the same calm org through the public API and CLI only (`scripts/demo/seed.sh`). The
step-by-step presenter walk through the UI is `docs/demo/GOLDEN-PATH.md`; this page adds the live
anomaly demo and the scenario catalogue.

## 1. Bring it up

```sh
scripts/demo/native-up.sh              # SQLite, http://127.0.0.1:18490
scripts/demo/native-up.sh --tls        # SQLite, https://127.0.0.1:18490 (as the container serves it)
```

For PostgreSQL give the server a database (the DSN travels in the environment, never on a command
line; in a sandbox `kpg dsn <name>` prints one):

```sh
export KEYORIX_DEMO_PG_DSN='<postgres dsn>'
scripts/demo/native-up.sh
```

To serve the dashboard from the same process build it in first (`make build-ui`, needs `pnpm`);
without it the server answers API-only and says so in its log.

What the script does: builds the server, CLI, TOTP helper and the scenario helpers
(`demo-dbexec`, `keyorix-mcp`, `demo-oidcissuer`, `demo-fakevault`, `keyorix-migrate`; each only
when missing; `--no-helpers` skips them, `--build-only` builds and stops) into `bin/`, creates `.demo-native/`
(gitignored: config, keys, SQLite file, server log, `state.env` with the demo logins at mode
0600), starts the server, enrols MFA for the three seeded accounts, seeds, then waits for the
first anomaly-detection pass and acknowledges the low-severity "first observed access" alerts the
seed itself caused. The bootstrap token is generated per demo (`openssl rand -hex 32`) into a
0600 file; it is never a fixed value and never on a command line. If the port is already held by
another demo the script stops before building or writing anything, names the holder, and leaves
that demo alone: stop it with `scripts/demo/native-down.sh` or start this one on a free port with
`KEYORIX_DEMO_PORT=<port>`.

It is idempotent. Run again with the demo up and it reprints the logins; with the data present and
the server stopped it restarts the server without reseeding. Stop with
`scripts/demo/native-down.sh`, add `--wipe` to delete the demo. `KEYORIX_DEMO_FOREGROUND=1` keeps
the script attached and stops the server on Ctrl-C.

Demo-only settings the script writes to the demo's own config: the anomaly detector runs every 15
seconds instead of hourly, loopback is a trusted proxy (so a script can present another client
address), break-glass is on, a local stand-in CI issuer is trusted for the OIDC scenario, and the
dynamic-secret sweeper runs every 10 seconds with a loopback PostgreSQL allowed as a target even
without TLS (the dynamic-credentials scenario's database). None of this is a production
recommendation.

### HTTPS: the container demo, and `native-up.sh --tls`

`scripts/demo/up.sh` serves **https://localhost:8080** (`KEYORIX_DEMO_PORT` moves it) straight
from the container, with the server's own private CA (ADR-126 `private-ca`): the container runs
`admin init --certificates private-ca --name keyorix-demo --root-key discard`, and at its first
start the server creates a CA for `keyorix-demo` (the container hostname) plus `localhost`,
`127.0.0.1` and `::1`, which is how the published port is reached. The root key is discarded at
creation (the explicit opt-in: a throwaway demo keeps no root copy; a new demo is a new CA). No
proxy, no cleartext listener, and the demo seed is the same.

`up.sh` exports the CA certificate from the container (`docker exec ... admin tls status
--ca-pem`, a local read) to `.demo-2-cli-home/demo-ca.pem` and prints its SHA-256 fingerprint,
which matches the `CA fingerprint` line of the server's banner (`docker logs keyorix-demo`). Every
client verifies against it, never with `-k`:

```sh
curl --cacert .demo-2-cli-home/demo-ca.pem https://localhost:8080/health
export KEYORIX_CA_FILE=$PWD/.demo-2-cli-home/demo-ca.pem        # the CLI
scripts/demo/check.sh --url https://localhost:8080 --no-ui      # finds the CA itself (or --ca-file FILE)
```

A demo volume from before this change (cleartext behind `source: proxy`) is not converted: the
container stops with a message saying so; run `scripts/demo/down.sh --wipe` and `up.sh` again.

`scripts/demo/native-up.sh --tls` does the same on host binaries (SQLite only): the secure config
with `private-ca` for `localhost` on the loopback bind, `https://127.0.0.1:18490`, the CA in
`.demo-native/ca.pem`, recorded as `DEMO_CA_FILE` in `state.env` so `check.sh --url` and the
scenario scripts verify against it. Without `--tls` the native demo stays the cleartext
DEV-ONLY one on loopback.

#### Trusting the demo CA in the browser

A browser does not know the demo CA, so until you trust it the presenter sees a certificate
warning on `https://localhost:8080`. Trust it once per demo (each `down.sh --wipe` + `up.sh`
makes a new CA: remove the old one, add the new one), from the checkout:

| | Add | Remove after the demo |
|---|---|---|
| macOS (Safari, Chrome, Edge) | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain .demo-2-cli-home/demo-ca.pem` | `sudo security delete-certificate -c "Keyorix Private CA Root" /Library/Keychains/System.keychain` |
| Windows (Chrome, Edge) | elevated prompt: `certutil -addstore -f Root demo-ca.pem` | `certutil -delstore Root "Keyorix Private CA Root"` |
| Debian / Ubuntu (system tools) | `sudo cp .demo-2-cli-home/demo-ca.pem /usr/local/share/ca-certificates/keyorix-demo.crt && sudo update-ca-certificates` | `sudo rm /usr/local/share/ca-certificates/keyorix-demo.crt && sudo update-ca-certificates --fresh` |
| Chrome / Chromium on Linux | `certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n keyorix-demo -i .demo-2-cli-home/demo-ca.pem` (libnss3-tools) | `certutil -d sql:$HOME/.pki/nssdb -D -n keyorix-demo` |
| Firefox (own store) | Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import, tick "Trust this CA to identify websites" | the same dialog, select "Keyorix Private CA Root", Delete or Distrust |

Then restart the browser. What trusting it means: the CA carries critical name constraints, so it
can vouch only for `keyorix-demo`, `localhost`, `127.0.0.1` and `::1`, never for another site, and
its root key no longer exists. Its issuer key does: it lives in the demo volume, encrypted under
the demo's fixed, public master passphrase, so anyone who can read that volume can sign a
`localhost` certificate your browser accepts while the CA is installed. Remove it after the demo.

No name avoids the warning offline: a name with a publicly trusted certificate needs the internet
(ACME) or a certificate from your organisation's CA, which this throwaway demo does not use.

One side effect of the 15-second cadence: every detector pass writes an
`admin_job.anomaly_alerts_run` audit row (actor `system`), four rows a minute with nobody using
the demo. The audit list hides them by default (#4829), and so does dashboard Recent Activity:
`keyorix audit logs` and the list behind the Audit page show people and machines only, and
`--event-type admin_job.anomaly_alerts_run` (or `include_system_jobs=true` on the API) brings
the rows back. `keyorix audit export`, `keyorix audit verify`, the audit chain head and the
dashboard's Audit Events (30d) still count them, so the Audit page's event total runs below
those three numbers by the number of passes so far.

### Seeding a server you started yourself (hosted demo kits)

`scripts/demo/seed-demo.sh STATE_DIR` is the seed on its own. It is what `native-up.sh` calls, and
what a kit that starts the server itself can pass as its seed script.

- **Non-interactive, one argument.** The server URL comes from `$KEYORIX_SERVER`, else
  `STATE_DIR/server.url`, else `http://127.0.0.1:18490`.
- **Idempotent.** With `STATE_DIR/state.env` present and the admin able to log in with the stored
  TOTP key it does nothing and exits 0. It never re-enrols an enrolled admin, so the authenticator
  entry stays valid for as long as the data lives.
- **MFA stays on.** The seed enrols TOTP for the demo admin itself, through the real API, and
  writes the setup key, the otpauth URI and the recovery codes to `STATE_DIR/admin-mfa` (mode 0600).
  Nothing secret is printed or passed on a command line; the presenter adds the key to an
  authenticator once, from that file. Limit: the server generates the TOTP secret when the admin
  enrols (the API cannot be given one), so a demo whose database was wiped and re-seeded gets a new
  key, written over `admin-mfa`; "reuse the same key on reset" holds only while the data persists.
- **Bootstrap token.** Read from `STATE_DIR/bootstrap-token` (mode 0600), generated with
  `openssl rand -hex 32` if missing. Start the server with `KEYORIX_BOOTSTRAP_TOKEN` set to that
  file's content before seeding. The server refuses a pinned token shorter than 32 characters, and
  no script in `scripts/demo` uses a fixed one (`up.sh` generates its own the same way).
- Writes `STATE_DIR/state.env` (0600): the seeded accounts' logins and TOTP keys and the CI
  machine token, which the scenario scripts read.

### How long a demo login and a demo token last

- **Sessions: 12 hours from login.** The demo config keeps the default `session.absolute_ttl: "12h"`, so a
  session (browser or CLI) ends 12 hours after the login that started it;
  staying active does not extend it. On a demo box that stays up for days, the first click after
  that shows "Your session has expired. Please log in again." Nothing else is lost: the data and the
  seeded accounts are untouched (a machine token has its own expiry, below). To log in again:
  - **Browser:** sign in as `admin` with the demo password and the 6-digit code from the
    authenticator entry added from `STATE_DIR/admin-mfa` (`.demo-native/admin-mfa` on a native demo).
  - **CLI:** `keyorix login --server <url> --username admin`; the password and code are read from
    `KEYORIX_PASSWORD` and `KEYORIX_MFA_CODE` (or `KEYORIX_PASSWORD_FILE` and
    `KEYORIX_MFA_CODE_FILE`), never from the command line.
  - **Demo scripts:** nothing to do. They keep a session in the CLI home and log in again by
    themselves when it is gone or expired.
- **Machine tokens: 90 days.** The CI token the seed issues (`ci-app`, `ci-pipeline-token`) and the
  tokens the scenarios and `trigger-anomaly.sh` mint all carry an explicit 90-day lifetime
  (`--expires-in-days 90`), so the demo does not depend on the server's default for a token issued
  without one. `keyorix machine token list ci-app --project default` shows the expiry date. A demo
  box older than 90 days has a CI token that no longer works: wipe and re-seed it
  (`native-down.sh --wipe`, then `native-up.sh`).

## 2. The calm baseline

A fresh demo shows no unexplained red: the dashboard Alerts tile, Compliance and Anomalies are
clean. There is exactly one deliberate, explainable gap:

> "One production secret, the payments webhook secret, has no rotation policy. That is the
> control the Compliance page flags, and the one we fix live." (`GOLDEN-PATH.md` section 1b)

`scripts/demo/trigger-anomaly.sh status` prints `calm: 0 open anomalies`.

The calm has a budget. The two volume rules count only value reads, the `read` rows of a
secret's access log (`keyorix secret access-log --id N` lists them); create, rotate, update,
`versions_list` and `metadata_read` rows do not count (#4829). The seed leaves `stripe-api-key`,
the secret a walk opens first, with 2 reads. 10 reads within an hour raise `frequency_spike` and
more than 20 within 24 hours raise `cumulative_rate` (both medium: the dashboard Security tile
turns into Alerts); today `cumulative_rate` counts each read of the last hour twice and so
arrives with `frequency_spike` at 11 reads (#4941). A visit to a secret's detail page adds a
`versions_list` row, which does not count, and each Reveal adds one `read` row. Keep to about
seven more Reveals or reads of one secret in the first hour, and after a rehearsal wipe and
re-seed (`native-down.sh --wipe`, then `native-up.sh`, about 90 seconds) instead of reusing the
demo.

The Compliance "Audit chain verified" tile and `keyorix audit verify` read the same chain but not
at the same moment. A Compliance request re-walks the chain when its last check is more than 5
minutes old; within the first minute the tile shows that check as it was, and after that it adds
"Up to this many events after the last check (newest #N), not yet verified: k". The two agree
when the tile's chain head plus k equals the `head id` that `keyorix audit verify` prints; to
see them identical, open Compliance after 5 quiet minutes and run `keyorix audit verify` right
away.

## 3. Anomaly detection, live

**Talk track: calm baseline, run a scenario, the anomaly + the audit trail + the alert appear,
investigate.**

Say: "Everything is quiet. Now an identity does something it has never done." Run one scenario in
a second terminal and switch to the Anomalies page. The alert is there within one detection pass
(the demo's cadence is 15 seconds; typically a few seconds to under half a minute). Then
investigate: open the alert (who, which secret, from where, when), open the audit log for the same
actor (the reads behind it), and note that the detection is metadata-only: secret values are never
examined.

```sh
scripts/demo/trigger-anomaly.sh list        # the scenarios
scripts/demo/trigger-anomaly.sh bulk-read   # run one
scripts/demo/trigger-anomaly.sh reset       # back to calm
```

Every scenario makes ordinary, authorised API calls that one of the product's existing detectors
flags. Nothing is faked or inserted.

| Scenario | What happens | Detector | Threshold | Shows as |
|---|---|---|---|---|
| `bulk-read` | A new machine identity reads 13 secrets it has never read | `principal_breadth` | 5 or more never-read secrets in the scan window (10 or more is high) | high, plus a low "first observed" alert per secret |
| `read-burst` | The CI identity reads one secret 25 times in a few seconds | `frequency_spike`, `cumulative_rate` | 10 or more reads in the window and over 3 times the hourly baseline; over 20 reads in 24 h on a secret averaging under 1 per day | medium, one each |
| `off-hours` | The off-hours band is moved over "now", then a secret is read | `off_hours` | a read inside the configured band (default UTC 22:00 to 06:00) | medium |
| `new-source` | The CI identity reads from a client address never seen | `new_ip` | first access from an address outside the 24-hour-quarantined baseline | low on a fresh demo (no history to compare), high once a secret has history |
| `login-burst` | Six wrong passwords against a throwaway account from one address | none (audit only) | the account locks after the fifth failure | audit rows `auth.login_failed`, `account.locked` |
| `probe` | alice, a viewer on one project, tries secrets outside her grant | none (audit only) | each refused value read is audited | audit rows `secret.read` with `outcome=denied` |

Two honest notes for the presenter. First, a failed-login burst and refused-read probing are not
anomaly alerts today: they leave audit rows and (for logins) a lockout, but the Anomalies page
stays empty for them. Say "audit trail", not "alert". Second, the detector de-duplicates an
equivalent alert (same secret, type, accessor and address) for one hour even after it is
acknowledged, so each run uses a fresh actor, a fresh source address or the next secret in a
rotation; the scenarios handle this and `reset` is permanent (the alert is not re-raised).

`reset` acknowledges every open alert (they stay in history and in the audit trail), restores the
off-hours setting, and revokes or deletes the actors the scenarios created.

Check it works: `scripts/demo/anomaly-check.sh` asserts that the seed is calm, that each scenario
produces its evidence, and that each reset returns to zero open anomalies.

Readiness walk of the running native demo: `scripts/demo/check.sh --url http://127.0.0.1:18490 --no-ui`.
It finds `.demo-native/state.env` by itself (the file whose `DEMO_URL` matches `--url`), or take
`--state FILE`. On a demo that has just come up it takes about 4 minutes, because it waits until
the server has been up 6 minutes before it counts open anomalies; its own scratch viewer
(`mfa-demo`) is not counted. On a fresh demo it is strict: any other open anomaly alert, or a
second compliance gap, fails. After reads or scenarios have run, add `--used`: open `new_user`/`new_ip` alerts from those
reads are then a printed WARN (exit 0), while any other alert still fails. `--used` also turns the
`emergency-access` gap (break-glass activations from earlier rehearsals that nobody has reviewed)
into a WARN that names the way to clear it. The latency step compares against a baseline from
`KEYORIX_DEMO_LATENCY_BASELINE_MS`, else `scripts/demo/latency-baseline.<host>.txt` (`hostname -s`;
keep it local, do not commit it), else the shared `scripts/demo/latency-baseline.txt` recorded on
another machine; the step output says which one it used.

## 4. Scenario catalogue

Each scenario is a repeatable script (`scripts/demo/scenario-<name>.sh`, secrets never on a command
line) with a short talk track. They share the native demo's state file; run them in any order.
Afterwards `trigger-anomaly.sh reset` clears the low "first observed" alerts they cause.
`scripts/demo/catalogue-check.sh [name ...]` runs them all against the running demo and prints one
PASS, FAIL, PENDING (needs Docker or kind) or SKIPPED (an input is missing) line each.

**1. Tamper-evident audit** (`scenario-tamper-audit.sh`). "An insider with database access edits
one audit row. The chain breaks at exactly that row, the posture control turns to a gap, and
restoring the row makes it valid again." The script rewrites a row directly in the database,
runs `keyorix audit verify --full` (BROKEN, first broken id), shows the Compliance control, and
restores it.

**2. Vault migration** (`scenario-vault-import.sh`). "Import from Vault with a dry run first. The
plan shows every source path and what it becomes; apply it; the application reads the same values
from Keyorix; run it again and nothing changes." The source is a Vault export file served by a
protocol stand-in; the real-Vault container walk is `vault-migration-demo.sh` (Docker).

**3. Install in under a minute** (`scenario-install-60s.sh`). "From the binary to a healthy server
with an admin account in five commands." The script times it and asserts under 60 seconds. The
container one-liner and the air-gapped bundle are written out in the script (`--docker`,
`--airgap`) but not run here.

**4. `keyorix run`** (`scenario-run.sh`). "The application is unmodified: Keyorix puts the secret
in its environment when it starts. Rotate the secret and the next start gets the new value." A
running process keeps the value it started with; restart after a rotation.

**5. CI without stored secrets** (`scenario-oidc-federation.sh`). "The pipeline presents the
five-minute token its platform issues. Keyorix checks the signature against the platform's keys,
maps issuer and subject to a machine identity, and audits the read against it. Another repo, an
expired token or a token for another audience gets a 401." The CI platform is a local stand-in.

**6. Dynamic database credentials** (`scenario-dynamic-credentials.sh`). "Keyorix creates a real
database role on demand. It works, it stops working when the lease ends, and a second lease is
revoked on the spot." Needs a PostgreSQL to hand roles out in
(`KEYORIX_DEMO_DYNAMIC_ADMIN_DSN`, or the Postgres demo's own database).

**7. Break-glass** (`scenario-break-glass.sh`). "alice is read-only. In an incident she activates
break-glass with a written reason, gets developer rights for thirty seconds, makes the change, and
the grant expires by itself. The activation is audited, admins are notified, and a second
administrator reviews it."

**8. Access request, approval and review** (`scenario-access-governance.sh`). "alice asks for
access to a project; an administrator approves it for four hours. At the next recertification the
independent reviewer revokes it. The completed cycle is the evidence the Compliance page reads
(ISO 27001 A.5.18; NIS2 Art. 21(2)(i); DORA Art. 9)."

**9. Compliance evidence** (`scenario-compliance-evidence.sh`). "One command produces a signed
evidence pack: the posture plus the records behind it. The auditor verifies it against the
deployment, and changing one byte makes verification fail."

**10. AI assistant over MCP** (`scenario-mcp-readonly.sh`). "The assistant gets an `agent` identity
with `project_agent`: it asks for a value and is refused, with the command that releases it. The
admin grants `project_agent_static_values`; now it reads one allowed secret and nothing else. There is no
write, rotate or delete tool, a secret outside its allow-list is refused, and the same token cannot
write through the API either. Every read is audited as the assistant."

**11. Kubernetes sync** (`scenario-k8s-sync.sh`). Written, not run here (needs Docker and kind):
"rotate the secret in Keyorix and the Kubernetes Secret follows; a restarted pod sees the new
value." Run it on the e2e VM after `KEEP=1 make k8s-e2e`.

**12. Share with expiry and revoke** (`scenario-share-expiry.sh`). "The owner lets alice rotate
one secret for twenty-five seconds. The share expires by itself; a second share is revoked by hand
and takes effect immediately. No role change, nothing to remember to undo."

## 5. Not covered here (pending e2e VM)

The container image path (`up.sh`), the browser walk of the UI, the real Vault and OpenBao
containers, Kubernetes with kind, and the docker one-liner and air-gapped installs were not run in
this environment. Everything above that says "verified" ran against the native server on SQLite
and PostgreSQL.
