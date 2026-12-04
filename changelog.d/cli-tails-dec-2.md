### Fixed
- **`keyorix mfa-reset request|approve` no longer echoes the authenticator code at the prompt.** It was read with a line prompt that echoes on a terminal; it is now hidden like the other code prompts. A test parses every `promptLine` call in `cli/cmd` and fails on one whose prompt asks for a code, password, passphrase, secret or token (#5096).
- **"Value/password is required" errors name the way in that works.** `user create`, `secret rotate` and `system init` no longer tell the reader to use `--password`, `--value` or `--admin-password` (refused flags); they name `KEYORIX_*[_FILE]`, stdin or the prompt.

### Testing
- **Pinned: `login --help` names the no-echo prompt and `KEYORIX_PASSWORD[_FILE]`** (#4943).
