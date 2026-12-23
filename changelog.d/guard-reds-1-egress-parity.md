### Fixed
- **The egress inventory and the OpenAPI status-parity baseline are green in enforce mode again.** `migrate/internal/vaultdiff` (a test-only Vault oracle) is now a `DEV` row and refuses redirects so `X-Vault-Token` cannot follow one to another host; 16 baseline rows the spec had already closed were removed.
