### Fixed
- **`keyorix mfa activate` and the step-up prompt no longer echo the code you type (CLI-PROMPT-ECHO-1).** On a terminal, `Enter TOTP code from your authenticator app:` and `Enter TOTP or recovery code:` now read with the same no-echo input as the password prompts, so a recovery code does not stay on screen or in the scrollback. A pipe or file on stdin works as before.
