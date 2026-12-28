## `admin restore` ends archived credentials and refuses a BROKEN archive before install

**What changes.**

- **Credentials.** After a restore every user signs in again (TOTP and WebAuthn enrolments
  stay), and every personal access token, machine credential and service-account token the
  archive carried is revoked. Unused MFA recovery codes are marked used and unused setup links
  expire. Dynamic-secret leases are not touched. `--keep-credentials` restores them as
  archived (for a move from SQLite to PostgreSQL, say) and records
  `admin.restore_credentials_kept`.
- **Audit chain.** The archive's chain is verified before install. BROKEN is refused (exit 1,
  nothing installed, the target left as it was); before, the archive was installed and the
  command exited 1 afterwards. The line reads `verify-audit on the restored database:
  <VERDICT> -- checked before install`.
- **No checkpoint key.** A restore that cannot derive the audit-checkpoint key is refused.
  `--forensic-keyless-verify` restores with a keyless check and records
  `admin.restore_forensic_keyless_verify`.
- **`--recover`** after a crash no longer re-runs the verification (it ran before install). A
  journal left by an older binary still gets the after-install check.

**What to do.** Plan to reissue machine credentials and tokens after a disaster-recovery
restore, or pass `--keep-credentials` when the move must keep them. Scripts that grepped
`do not trust this restore` should grep `refusing to restore: the archive's audit chain is
BROKEN` instead. See [restore-failure-modes.md](../operator/restore-failure-modes.md).
