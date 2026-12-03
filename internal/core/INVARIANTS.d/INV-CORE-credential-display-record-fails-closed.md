- **INV-CORE-credential-display-record-fails-closed** A credential shown to an administrator
  out of band (an MFA-reset or reissued one-time password, a new user's one-time password, a
  setup link returned instead of sent) is handed out only when its `credential.displayed_out_of_band`
  row is written (#4963, Andrei 2026-12-02). Where the credential commits in an audited
  transaction (`ApproveMFAReset`, `ReissueOneTimePassword`) the row is written inside it
  (`auditCredentialDisplayedOutOfBandOn`), so a refused row commits nothing. Elsewhere
  (`CreateUserWithOneTimePassword`, `deliverSetupLink`) the row is written after the commit by
  `auditCredentialDisplayedOutOfBand`, which returns `ErrCredentialDisplayUnrecorded` (with
  `ErrMutationAuditUnavailable`) and the credential is withheld: nobody holds it, and a resend
  supersedes the token / `ReissueOneTimePassword` replaces the password. Transports answer it
  503 `audit_unavailable` with `CredentialDisplayUnrecordedMessage` ("issue a new one"), never
  "nothing was changed". The row never carries the credential.
  Why: the display record is the one audited "a human saw this credential" checkpoint (ADR-028).
  Guard: `internal/core/credential_display_fail_closed_test.go` (`TestCredentialDisplay_*`),
  `credential_display_sentinel_test.go`,
  `server/http/handlers/audit_unavailable_credential_display_test.go`,
  `internal/core/guards/post_commit_audit_discard_guard_test.go`.
