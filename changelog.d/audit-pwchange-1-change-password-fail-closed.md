### Security
- **A password change commits with its audit row or not at all.** `POST /auth/change-password`
  wrote `auth.password_changed` after the new hash and the session purge had committed, and
  discarded the result, so during an audit outage a password changed with no audit record. The
  row is now the last statement of the change's own transaction: a refused row answers
  `503 audit_unavailable` and leaves the old password and the other sessions as they were
  (`TestChangePassword_AuditRefused_PasswordUnchanged`, SQLite and PostgreSQL;
  `TestChangePassword_AuditOutage_503NothingChanged`). Upgrade note:
  section "A password change is refused while the audit log refuses its row" in `docs/UPGRADING.md`.
