### Internal
- Comments in `internal/core` that still named `GET /auth/setup/{token}` now name `POST /auth/setup/describe` and `/setup#<token>`, and the fuzz sink table no longer lists the removed `GetSetupToken` handler (it lists `DescribeSetup`). No behaviour change.
