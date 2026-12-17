### Fixed
- **A recovery code is no longer spent by a login the account lock refuses.** The login second factor now consumes the recovery code in a transaction under the account's row lock and rolls it back when the account is locked, so a login refused by the post-match lock re-check leaves the code unused.
