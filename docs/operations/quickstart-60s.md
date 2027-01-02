# Quick start in about a minute: download to first secret read

The shortest honest path from "nothing on the machine" to reading back a secret you
stored, using the published release binaries: **one node, SQLite, no Docker, no
compiler**. It is for trying Keyorix, not for running it. For a deployment you keep, use
[SELF_HOSTING.md](../SELF_HOSTING.md) and [QUICK_START.md](../../QUICK_START.md).

**The step-by-step first run is [../getting-started.md](../getting-started.md).** This page
keeps the same path as a single script, with the timing measurements and the notes on what it
leaves out.

"Honest" means every step a secure install needs is here. Nothing is skipped by weakening a
default: TLS is on (a self-signed certificate on v0.97.0, a private CA on later builds), MFA is required for the admin, and the
secrets (master passphrase, bootstrap token, admin password) are generated into `0600` files
rather than typed.

The macOS (Apple silicon) commands are shown, with `P=darwin_arm64`. Set `P` to
`darwin_amd64` (Intel Mac), `linux_amd64` or `linux_arm64` for another platform, and use
`sha256sum -c` instead of `shasum -a 256 -c` on Linux. The release assets
are listed on the [releases page](https://github.com/keyorixhq/keyorix/releases).

## The steps

Work in an empty directory; everything is created in it.

```bash
V=v0.97.0   # the release you want; v0.96.1 and later have `admin generate-secrets` and `mfa enroll`
P=darwin_arm64   # your platform
BASE=https://github.com/keyorixhq/keyorix/releases/download/$V
curl -fsSLO $BASE/keyorix-server_$P
curl -fsSLO $BASE/keyorix_$P
curl -fsSLO $BASE/checksums.txt
shasum -a 256 -c --ignore-missing checksums.txt   # both lines must say OK
mv keyorix-server_$P keyorix-server && mv keyorix_$P keyorix
chmod +x keyorix-server keyorix
```

Create the secrets, then the config, keys and schema. The `*_FILE` variables make every
`keyorix-server` command read the secret from its file. The files must be `0600` (or
`0400`): `generate-secrets` creates them that way, and the server refuses to start with a
more open file. The `admin` commands refuse it too, with the same message (checked in v0.97.0; the
v0.96.1 to v0.96.3 releases let `admin` accept such a file and only the server refused it). The server also
generates its own one-time bootstrap token if you give it none, but logs it masked, so it
cannot be exported: keep using the file.

```bash
./keyorix-server admin generate-secrets
export KEYORIX_MASTER_PASSWORD_FILE=$PWD/secrets/master_password
export KEYORIX_BOOTSTRAP_TOKEN_FILE=$PWD/secrets/bootstrap_token
./keyorix-server admin init
```

This is the v0.97.0 release, whose plain `admin init` writes a self-signed `certs/server.crt`.
Builds after v0.97.0 write no certificate by default: plain `admin init` without a terminal
chooses a private CA for `localhost` (ADR-126), and the server refuses its first start (exit 78)
until it has `KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE` and a root-key export path outside this
directory. On such a build follow [../getting-started.md](../getting-started.md) steps 2 to 4
(`--certificates private-ca --root-key-export-path ...`, then `admin tls status --ca-pem > ca.pem`
and `KEYORIX_CA_FILE=$PWD/ca.pem`), or pass `--certificates self-signed` to keep this page's
`certs/server.crt` path.

The v0.97.0 release's `admin init` does not show a recovery key; you create it in the
last step below. Builds after v0.97.0 run the recovery-key ceremony inside `admin init`
(and `admin migrate` for PostgreSQL) when stdin is a terminal: it ends with the admin
recovery key screen, so finish it before you paste the next lines, or they are read as
answers to it. Then:

```bash
./keyorix-server admin encryption init
./keyorix-server admin migrate
./keyorix-server admin recovery-key rotate   # v0.97.0: shows the recovery key ONCE on a terminal: store it offline
```

On a build after v0.97.0 that already showed the key during `admin init`, skip `rotate`: it
replaces that key with a new one.

Run `rotate` in a terminal. **The v0.97.0 release does not refuse without one.** Run with
stdin from `/dev/null` it printed the key in a box on stdout, so a script or CI log would hold
it, and it has no `--recovery-key-file` (`unknown flag`); only `--recipient <age1pq1...>` (with
`--output <file>`) keeps the key off the screen. Builds after v0.97.0 refuse without a terminal
(`no terminal, so the key would land in a log or a pipe`) and add `--recovery-key-file <path>`
(a new 0600 file outside the whole data directory, not only outside `keys/`; the command
refuses a path inside it). `admin init` and `admin migrate` take the same flag there. Check with
`./keyorix-server admin recovery-key rotate --help`.

Start the server in a second terminal (same directory and same two `export` lines):

```bash
export KEYORIX_MASTER_PASSWORD_FILE=$PWD/secrets/master_password
export KEYORIX_BOOTSTRAP_TOKEN_FILE=$PWD/secrets/bootstrap_token
./keyorix-server
```

Back in the first terminal, create the first admin, log in, enrol the second factor and
store and read a secret. On v0.97.0 `admin init` generated a self-signed certificate; tell the CLI to
trust it:

```bash
export KEYORIX_CA_FILE=$PWD/certs/server.crt
export KEYORIX_ADMIN_PASSWORD_FILE=$PWD/secrets/admin_password
./keyorix system init --server https://localhost:8080 --admin-username admin --admin-email admin@keyorix.local
./keyorix login --server https://localhost:8080 --username admin   # prompts for the password: the contents of secrets/admin_password
./keyorix mfa enroll      # add the printed secret to an authenticator app
./keyorix mfa activate    # prompts for the app's 6-digit code, then the password; save the recovery codes
printf 'my first secret' > first.txt
./keyorix secret create --name first --from-file ./first.txt
rm -P first.txt
./keyorix secret get --id 1 --show-value
./keyorix status          # server, logged in, health, version compatibility
./keyorix doctor          # seven read-only checks, each failure with a next step
```

The `secret get` command prints `my first secret`. That is the first secret read.
An authenticator code works once: if you run `keyorix login` again straight after
`mfa activate`, it needs the app's next code, not the one you just activated with.
`keyorix status` is the connection check. `keyorix doctor` runs a fuller checklist, and
prints this against the server above (v0.97.0, the paths shortened):

```
keyorix doctor -- https://localhost:8080 (CLI v0.97.0)

  PASS  config     server https://localhost:8080 (from the credentials file); token from the credentials file; CA file ./certs/server.crt (from KEYORIX_CA_FILE)
  PASS  reachable  GET /health answered 200 in 4ms
  PASS  tls        chain verifies against ./certs/server.crt (TLS 1.3, key exchange X25519MLKEM768); chain: CN=keyorix-server (self-signed by admin init); leaf expires 2028-01-03 (in 396 days)
  PASS  version    server API v1; this CLI v0.97.0 targets v1; server build v0.97.0: compatible
  PASS  clock      this machine's clock matches the server's (within 2s)
  PASS  auth       logged in as admin (roles: admin, system_viewer)
  PASS  audit      audit chain valid: 17 chained events, head id 17; last full re-walk 2026-12-02T10:47:34.502913Z

7 passed, 0 warning(s), 0 failed, 0 skipped
```

It exits 1 if any check fails. For host-side checks stop the server and run
`./keyorix-server admin diagnose`.

Two details of the **released** CLI (checked in v0.97.0) that cost a first-time user a minute each:

- `login` and `mfa activate` prompt for the password (and the 6-digit code), so the
  sequence above needs someone at the keyboard: open `secrets/admin_password` in an editor
  to copy it. A script can use the non-interactive form instead, which v0.97.0 accepts:
  `KEYORIX_PASSWORD_FILE=$PWD/secrets/admin_password` for `login` and `mfa activate`, and
  `KEYORIX_MFA_CODE=<6 digits>` for `mfa activate` (`login` also reads `KEYORIX_MFA_CODE`
  or `KEYORIX_MFA_CODE_FILE` when the account has MFA). Do not pass the password or the
  code with a flag: that puts it in `ps` and your shell history. The v0.96.1 to v0.96.3
  releases have neither variable.
- `mfa enroll` prints an `otpauth://` link and the secret, not a QR code. Enter the secret
  by hand in the authenticator app.

## What was measured

Measured on one Mac, not a performance claim. Machine time for the commands above, run by a script on one Apple silicon MacBook Air
(macOS, loopback network, release `v0.96.1`, a real download from GitHub each time, empty
directory each time). The script supplied the password and the 6-digit code itself with the
`--password`/`--code` flags, because a script has no one to type them.

| Run | Includes `recovery-key rotate` | Total |
|---|---|---|
| 1 | no | 6.6 s |
| 2 | no | 6.0 s |
| 3 | yes | 18.6 s |
| 4 | yes | 25.3 s |
| 5 | yes | 22.0 s |

Runs 3 to 5 are slower in every command, not in one step, and the machine was shared with
other jobs at the time; load was not controlled or measured, so treat that as the likely
cause, not a finding. The honest statement is: **on this one machine, the commands took
between 6 and 25 seconds.** A person adds the time to copy a password, open an authenticator
app and type a code, which was not measured. Nothing here says how long it takes on another
machine, another network, or with a different release.

## What this path does not give you

- No web UI check was made on these binaries.
- On v0.97.0 the certificate is self-signed and only the CLI on this host trusts it. The private
  CA of later builds serves `localhost` on the loopback address only until `admin init` is given
  `--name <dns-or-ip>`.
- SQLite, one node, no backup. Back up `keys/` and `keyorix.db` together before you rely on
  anything stored (see [SELF_HOSTING.md](../SELF_HOSTING.md)).
- On a fresh SQLite install the server started and served requests when `admin migrate` was
  skipped (observed once, v0.96.1, not investigated). The documented sequence keeps it,
  because it also applies pending migrations on later upgrades.
