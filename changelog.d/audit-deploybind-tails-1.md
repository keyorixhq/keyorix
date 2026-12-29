### Security

- Audit deployment binding: a process that adopts the stored `audit_deployment_id` row on its
  first load now checks it against the in-chain binding marker and refuses a row that names another
  deployment, instead of adopting a replaced row.

### Fixed

- Audit deployment binding: the mint re-signs the retention anchor by compare-and-set, so a
  retention purge that runs during the first start's binding no longer has its new anchor
  overwritten (which made the trail read BROKEN); the mint binds again over the new anchor. This
  also holds for the first purge on an install that has no retention anchor yet.

### Documentation

- Upgrade note on the first start that binds the audit trail under the Helm chart with more than
  one replica: the intended two-pod race, an overlapping old-release pod, and how to get a
  deterministic first start.
