### Testing
- **The web setup and SSO completion pages are tested for token hygiene in the browser.** A page test opens `/setup#<token>` and `/auth/sso/complete#...` and asserts that, after load and after the consume, login-failure and error paths, the token never appears in `location`, `history` state or arguments, a `navigate()` target, the rendered page or any console channel.
