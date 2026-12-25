### Security
- **A machine token issued without a lifetime now expires after 90 days.** Before, an
  absent or 0 `expires_in_days` minted a token that never expired. A never-expiring token
  is now issued only on explicit request: HTTP `never_expires: true`, gRPC
  `never_expires = true`, CLI `--never-expires`, or "Never expires" in the web form.
  `never_expires` together with `expires_in_days` > 0 is refused as invalid input. Tokens
  already issued keep their stored lifetime. The CLI and the web form show the resulting
  expiry with the issued token, and the `token_issued`/`token_rotated` audit rows name it.
  `keyorix-migrate` asks for 90 days explicitly. ADR-030, Amendment 2026-12-24.
