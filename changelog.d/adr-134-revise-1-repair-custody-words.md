### Documentation
- **`admin audit repair-row` no longer claims two-person control.** Its help, the
  audit-chain-break runbook, known-limitations and the repair ADR draft now say what the
  inputs prove (the master passphrase and a valid recovery key) and what they do not: the two
  names are typed, not authenticated, and `admin recovery-key rotate` asks for neither the old
  key nor the passphrase, so one person with the passphrase and a shell on the host can repair
  alone. Custody is one secret, the passphrase. A rotation shows afterwards as an
  `admin.recovery_key.rotated` event ("now generation N"). Behaviour is unchanged; a new test
  pins the rotate premise the wording rests on.
