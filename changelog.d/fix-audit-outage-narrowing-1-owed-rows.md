### Security
- **Narrowing changes no longer lose their audit row during an audit outage (ADR-112 Amendment 9, rules 2 and 9).** These changes now commit together with a pending record of the row they owe. If the audit log refuses the row, the change still happens and `BackfillPendingAuditEvents` writes the row later:
  - an access-review campaign revoke decision;
  - an access-review grant revoke (`access_review.revoked`);
  - a dynamic lease revoke and revoke-all (`dynamic_lease.revoked`);
  - the password-expiry gate's move to `password_reset_required` (`account.password_reset_required`, which previously had no row at all);
  - ending a completed setup-only session (`account.setup_completed`).
- **Lease revoke during an audit outage now reports success.** Before, a lease revoke whose row was refused reported failure (and revoke-all counted the lease as failed), although the target credential had already been dropped.
- **Access-review grant attestation fails closed.** It changes no grant, so a refused `access_review.attested` row now refuses the attestation with 503 instead of recording it without a trail.

### Removed
- `core.RevokeUserCredentialsForDeactivation`, which had no caller since the `/system` proxy routes were deleted (#2171).

### Testing
- New SQLite tests, each with a PostgreSQL twin gated on `KEYORIX_TEST_PG_DSN`:
  - `TestDynamicLeaseRevokeAuditRows_RevokeCommitsRowOwed`;
  - `TestDynamicLeaseRevoke_LeaseRowGone_TargetDropRowStillOwed`;
  - `TestPasswordExpiryGate_AuditOutage_RowOwed`;
  - `TestEndSetupSession_AuditOutage_RowOwed`;
  - `TestAccessReviewAttestGrant_AuditOutage_FailsClosed`.
- The owed revocation matrix gains two kinds (38 in all): `decide-access-review-item-revoke` and `revoke-access-review-grant`.
- faultops: the oracle now expects the owed rows of the four lease-revoke REST/gRPC ops and the access-review grant revoke.
