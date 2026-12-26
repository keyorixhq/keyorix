# v0.98.0-rc.1 gate re-run: drill notes

Session RC-098-GATE-RERUN-2 (backlog N7 / R1.9), run 2026-12-26 natively on a Mac (arm64), no
containers. New side: `origin/main` plus this PR's drill changes; old side: `v0.97.0` built from its
tag with `-X .../internal/version.Version=v0.97.0`. PostgreSQL on loopback with a plain connection
(`sslmode=disable`), one fresh empty database per run. DSNs were read from files outside the repo.

## Upgrade and rollback, v0.97.0 to main (`scripts/drills/upgrade.sh`)

| Backend | Result | Elapsed |
| --- | --- | --- |
| SQLite | `UPGRADE DRILL PASSED` | 178 s |
| PostgreSQL | `UPGRADE DRILL PASSED` | 178 s |

Per backend the drill proves: seeded data and logins read after the upgrade, `verify-audit` VALID before
and after, rollback by restore of the pre-upgrade backup with the v0.97.0 binary (the post-upgrade
write is gone, the chain is VALID), and the in-place v0.97.0 restore over migrated data is refused.

Machine-token lifetimes (MACHTOKEN-DEFAULT-1, #6055), added to the drill in this PR:

- A token issued with no lifetime on v0.97.0 shows `Expires: never`, still reads its secret after the
  upgrade and still lists as never-expiring (tokens issued earlier are unchanged).
- A token issued with no flags on main expires 90 days out (2027-03-26 for a 2026-12-26 run); the
  drill accepts 89 to 91 days.
- `--never-expires` still gives a token with no expiry.

## Audit chain restart (`scripts/drills/restart-chain.sh`)

| Backend | Result | Elapsed |
| --- | --- | --- |
| SQLite | `RESTART-CHAIN DRILL PASSED` | 461 s |
| PostgreSQL | `RESTART-CHAIN DRILL PASSED` | 602 s |

A modified row reads BROKEN; `restart-chain` without `--confirm` writes nothing; `--confirm --plan`
gives RESTARTED (exit 7), checkpoints resume, and the chain still reads RESTARTED after a server
restart. New in this PR: the audit integrity notice (ADR-134 D7, #6047) is checked on three read
surfaces. Before the restart there is none on REST, `keyorix audit logs` or gRPC. After it, REST
`data.integrity_notice`, the CLI's stderr, gRPC `GetAuditLogs` field 8 and the `StreamAuditLogs` header
`keyorix-audit-integrity-notice-bin` all carry the same message. The gRPC read is
`scripts/drills/tools/grpcaudit.go`.

### Finding: the offline verifier does not name `--resume-seal`

After a restart that stopped part way, `keyorix-server admin verify-audit` reads BROKEN but its reason
does not name the `--resume-seal <digest>` to use. The failed `restart-chain --confirm` command's error
and the online status (`GET /api/v1/audit/verify`) do. The drill's step 5 expected the offline text to
name it and failed on both backends; it now takes the digest from the failed command and requires the
online status to name the same one, and it still requires `Verdict: BROKEN` on the offline log. BROKEN
fails closed, but the offline verifier misses the ADR-134 §4.4 diagnosis: tracked as #6169, which the
drill names at the relaxed check. `docs/operator/audit-chain-break-runbook.md` (section 7) now sends the
operator to the failed command's error or the online status for the digest.
