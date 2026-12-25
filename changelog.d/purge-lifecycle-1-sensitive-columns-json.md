### Security
- **MFA recovery-code hashes and SSO PKCE verifiers no longer serialise to JSON.** Both fields are now excluded from a model's JSON form, like the other password hashes, token hashes and ciphertexts. They are still stored and still carried in backups. No API response included either field.
