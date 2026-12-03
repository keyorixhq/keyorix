### Added

- `keyorix mfa-reset request|list|approve|cancel`: the two-administrator MFA reset for a user who lost the authenticator and has no recovery code is now available from the CLI, not only the web UI or `curl`. Each administrator confirms their own step with a current code from `KEYORIX_MFA_CODE[_FILE]` or a prompt (never a flag); `approve` prints the user's one-time password once. `list` and `request` accept `-o json|yaml`. No server behaviour changed.
