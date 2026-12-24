### Security
- **Purging a soft-deleted user now deletes everything it still owned.** The retention purge used to remove the user's role grants, group memberships, shares, PATs, ACLs and sessions but keep its TOTP secret, recovery-code hashes, step-up tokens, WebAuthn credentials, password history, password-reset tokens, IdP links, API and setup tokens, project memberships, access requests, notifications, settings and stats snapshots. Those rows are now deleted in the same transaction. Audit events, the API call log, break-glass activations, approval sign-offs, secrets the user owned and version comments stay as historical records.

### Fixed
- **`admin restore` no longer refuses archives taken after a user purge.** Restore's dangling-reference check used to find the purged user's leftover rows and audit trail and refuse the archive, with no override. The kept historical references are now classified and skipped, and the rest are gone.
