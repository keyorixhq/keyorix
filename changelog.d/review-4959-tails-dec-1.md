### Security
- **Two concurrent deletes of a connector's last two Connect ref-grants can no longer leave the connector open without the widening being classified (#4968).** The delete now takes a per-connector lock (and the same key inside its transaction on PostgreSQL), so the second delete counts the grants after the first committed and runs as the fail-closed, audited widening delete.

### Fixed
- **A failed soft-delete purge step reports its own error (#4969).** Each `Purge*Before` step runs in a nested transaction opened by core, so a database failure in one step cannot abort the shared transaction and surface as "audit unavailable".
- **A failed dynamic-lease renewal puts the target back to the old expiry even when the request was cancelled (#4970).** The put-back runs on a context detached from the request's cancellation, bounded by a 15 s timeout.
- **The security posture snapshot is saved before its audit rows (#4971).** Both still commit in one transaction; the order keeps the audit append the last statements before the commit.
