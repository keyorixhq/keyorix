# PostgreSQL pilot proof

Session PG-PILOT-PROOF-DEC-1 (backlog R1.11), run 2026-12-02 on a Mac with native binaries built from
`main` at `e1248df7f`. PostgreSQL 16.16 on loopback, plain connection (`sslmode=disable`, so
`admin validate --posture` reports the one expected deviation). No containers. This page is the
PostgreSQL side only; the SQLite side is the runbook walks and drills in [docs/operator](../operator/),
the upgrade is [UPGRADING.md](../UPGRADING.md), the SQLite to PostgreSQL move is
[sqlite-to-postgres-proof.md](sqlite-to-postgres-proof.md).

Every step below was run with the real `keyorix-server` and `keyorix` binaries against a throw-away
database. Install paths, the database role and the database host are replaced by placeholders;
passwords, recovery keys, one-time passwords and TOTP secrets were generated for the run and are never
printed. The walk used `scripts/drills/lib.sh` for seeding and the documented commands for everything
under test. Exit codes are the commands' own.

## Verdict

See "Verdict" at the end of the page (filled in after items 1 to 4).

## 1. Fresh install on PostgreSQL

The steps are those of [postgres-single-binary.md](postgres-single-binary.md), run in an empty
directory with the database password in a `0600` file (`KEYORIX_DB_PASSWORD_FILE`) and the master
passphrase from `generate-secrets` (`KEYORIX_MASTER_PASSWORD_FILE`).

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| 1.1 | `keyorix-server admin generate-secrets` | three `0600` files, values never printed | `created .../secrets/master_password (0600)`, `bootstrap_token`, `admin_password`; exit 0 | PASS |
| 1.2 | `keyorix-server admin init --storage-type postgres --config ./keyorix.yaml` | config + TLS cert + metrics token, no SQLite file | `Config written with storage.type: postgres and no SQLite file.`, no `keyorix.db`; exit 0 | PASS |
| 1.3 | set `storage.database.dsn` (`host=<db host> port=<port> user=<role> dbname=<db> sslmode=disable`), write `secrets/db_password`, then `admin init --config ./keyorix.yaml` | connects, creates nothing in the database | `Database: storage.type is "postgres", no local database file to create`; `database TLS: the dsn's sslmode=disable -- connection is NOT encrypted`; exit 0 | PASS |
| 1.4 | `keyorix-server admin encryption init --config ./keyorix.yaml` | DEK generated and wrapped | `Generated and wrapped new DEK`, `Key version: v1`; exit 0 | PASS |
| 1.5 | `keyorix-server admin migrate --config ./keyorix.yaml` | schema created | `database migrated successfully`; exit 0 | PASS |
| 1.6 | `keyorix-server admin validate --posture --config ./keyorix.yaml` | page says "No deviations found" | `1 deviation(s) ... storage.database.insecure_disable_database_tls`, exit 1. This is the `sslmode=disable` of the test database, which the page's own error table names; with `sslmode=require` or `verify-full` it is the clean result (pending e2e VM) | PASS (expected deviation) |
| 1.7 | `keyorix-server admin recovery-key rotate --config ./keyorix.yaml` | key shown once | `Recovery key generated (generation 1).` plus the banner; exit 0 | PASS |
| 1.8 | start `keyorix-server`, `curl --cacert certs/server.crt https://127.0.0.1:<port>/health` | healthy | `{"auth_rate_limit":"ok","status":"healthy",...}` | PASS |

Journeys on the running server (the CLI as an operator would use it):

| # | Command | Result |
|---|---|---|
| 1.9 | `keyorix system init` (first admin, bootstrap token), `keyorix login` | PASS |
| 1.10 | `keyorix mfa enroll`, `keyorix mfa activate` (TOTP), then login with password and code | PASS |
| 1.11 | `keyorix project create` x2, `keyorix secret create` x3, `keyorix secret update` x2 (three versions of secret 1) | PASS |
| 1.12 | `keyorix user create --one-time-password` (second user), `keyorix rbac assign-role` x2, `keyorix share create --secret-id 1 --recipient-id 2 --permission read` | PASS |
| 1.13 | `keyorix machine create`, `machine token issue`, `machine grant-role`; the token reads secret 1 over the API | PASS |
| 1.14 | `keyorix project list`, `secret list`, `user list`, `share list --secret-id 1` list what was created (3 projects incl. `default`, 3 secrets, 2 users, 1 share); every secret decrypts to the value that was written | PASS |

Audit chain, online and offline:

```
$ keyorix audit verify
Audit chain: VALID
  chained events:   34
  head id:          34
  checkpoint:       checked against a signed in-DB checkpoint (on-box truncation detection)
[exit 0]
$ keyorix audit verify --full
Audit chain: VALID                      [exit 0]
$ keyorix-server admin verify-audit --config ./keyorix.yaml        # server stopped
Verdict: VALID
  range:            id 1..41
  chained events:   41
[exit 0]
$ keyorix-server admin verify-audit --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key
Verdict: VALID   (anchor authenticated)                            [exit 0]
```

(Event counts are from one run; they differ on every install.)

Item 1: **PASS**. 1.6 is a PASS only because the test database has no TLS; the verify-full variant is
listed under "Pending e2e VM".
