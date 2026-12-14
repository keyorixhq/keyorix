### Documentation
- **Operator docs state three behaviours that were only in the upgrade notes or the code.**
  `docs/operator/known-limitations.md` now says what an operator sees when the IdP's SCIM groups
  predate schema epoch 14 (`404` until adopted, how to adopt, the rolling-upgrade window with the
  floor at 3) and that peer tokens issued by a machine identity suspended or revoked before
  AUTHN-LINEAGE-TAILS-1/-2 stay valid, with the audit and `keyorix machine token` commands that
  find and revoke them. `docs/operator/startup-refusals.md` gains a section for the boot
  refusals it was missing: removed 0.98.0 keys, the `server.certificates` block, the private CA and
  ACME sources, a stale DEK on PostgreSQL, further value checks and the start-up steps after
  configuration is accepted.
