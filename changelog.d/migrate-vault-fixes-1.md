### Fixed
- **`keyorix-migrate vault --apply` exits non-zero when an item is left unwritten (#6107).** This covers a write that fails and an item that already failed in the plan (a lookup error, a value over the hard size ceiling). A failed apply lists each failed path with its reason, never a value, ends with `N items failed, M written` and returns an error; a clean apply still exits 0.
- **`keyorix-migrate` retries `429` and `503` (#6106).** Both the Keyorix and the Vault client retry a bounded number of times, honour `Retry-After`, add jitter, stop at a total wait cap and stop on context cancellation, then fail with an error that names the status. Server rate limits are unchanged.
- **`vault plan-access` no longer prints an empty plan when the role LIST is denied (#6104).** A 403 or a failure on the AppRole, Kubernetes or userpass LIST is an error naming the path and the `list` capability the token lacks. A 404 (no entries) is still empty.
- **`migrate/healthscan-policy.hcl` enables the three scan checks that a real server refused (#6105).** `sys/audit` and `auth/token/accessors` carry `sudo`, which the server requires; the role and users LIST stanzas end in a slash. The "enable with" hint now prints the capability that is missing instead of the stanza already in the file.

### Testing
- **The `migrate` policy guard allows `sudo` on exactly `sys/audit` and `auth/token/accessors` (#6105).** Every other path stays read/list only.
