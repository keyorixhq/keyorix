### Fixed
- **`POST /api/v1/auth/change-password` answers 403 `AccountBlocked` when the account was suspended, deactivated or deleted while the change was in flight.** It answered 400 with an internal message. Nothing changes in either case; clients branch on `error`.
