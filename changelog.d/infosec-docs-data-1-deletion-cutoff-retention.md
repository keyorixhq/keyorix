### Documentation
- **What deletion removes, and the response to a leaked master passphrase.** New
  `docs/data-lifecycle.md`: the sentence we promise about deleting a secret (a purge removes data
  from the live database only; earlier backups, exports and the audit trail keep it), that every
  secret version is kept until the secret is purged, and which personal data stays in audit rows
  after a user purge. Dated notes in ADR-032 and ADR-010; the same sentence in the security FAQ.
  `docs/operator/key-rotation-runbook.md` gains the ordered response to a leaked master
  passphrase, and `docs/operator/known-limitations.md` an entry on dynamic credentials issued
  after the archive a restore came from.
