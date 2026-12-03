## A change that cannot be recorded in the audit log is now refused

Since v0.97.0 more operations write their audit row in the same transaction as the change. If the
audit log cannot take the row, the change is refused and nothing is changed. Before, many of them
went ahead and only logged the failure (or printed a note and exited 0). This only shows during an
audit-database outage; nothing changes while the database is healthy.

**API clients and scripts.** These answer `503` with a `Retry-After` header and the error code
`audit_unavailable`, message `could not record the change in the audit log; nothing was changed,
retry` (gRPC: `Unavailable`): secret rotate (on demand, bulk and scheduled), copy, move, classify,
extend-expiring and ownership transfer, folder create, auto-rotate and retention overrides,
secret dependencies, environment clone and copy-secrets, OIDC binding and machine-token changes,
dynamic-secret config, lease issue and renew, membership and Connect ref-grant changes, break-glass
review, access-review attest, setup-link and invitation links, and the audit CSV,
compliance-evidence and access-log exports (nothing is exported). Retry after the audit database is
healthy. A bulk operation reports each refused item as failed with the same fixed message and does
not return the storage error. Revocations (deleting an OIDC binding,
disabling a dynamic-secret config, revoking a membership) are never blocked by the audit log.

**`keyorix-server admin` commands now exit non-zero** where they used to print `note: could not
record this action to the audit chain` and exit 0: `admin init`, `admin migrate`, `admin restore`
and the `admin encryption` commands (`init`, `rotate`, `rotate-kek`, `upgrade-aad`, `fix-perms`,
`clear-stale-salt-pending`, `migrate-provider`, `auth-encryption`). Look for these messages:

- `nothing was changed: the audit event could not be written before the action`: the command did
  nothing. Fix the database and run it again.
- `init completed, but it is not recorded in the audit chain; re-run `keyorix-server admin init` to
  record it` and the same for `admin migrate`: the work is done and the re-run only records it.
- `the restored data is committed, but the restore is not recorded in the audit chain yet`: the
  restore journal is kept and the server refuses to start until you run `keyorix-server admin
  restore --recover`, which writes the missing events (`docs/operator/restore-failure-modes.md`,
  step 6).

If a cron job or a deployment script ran these commands and treated exit 0 as success, it now fails
during an audit outage: that is the intended signal.

One run stays unrecorded: `admin init` on PostgreSQL before `admin migrate` has created the schema
(`docs/operator/known-limitations.md`).
