## `upgrade-aad` also binds API tokens, API client secrets and password-reset tokens

`keyorix-server admin encryption upgrade-aad` re-sealed only `mfa_secrets`,
`dynamic_secret_configs` and `dynamic_secret_leases`. Databases that went through releases up to
v0.91.0 can also hold `api_tokens`, `api_clients` and `password_resets` rows that
`auth-encryption migrate` encrypted without associated data; until now only a full DEK rotation
bound those to their owner or client ID. `upgrade-aad` now re-seals them as well, under the
current DEK, and its summary counts them.

New: `keyorix-server admin encryption upgrade-aad --dry-run` prints, per table, the encrypted rows
the command would re-encrypt and how many of them are still in the legacy no-AAD form, and writes
nothing. A row that cannot be decrypted fails the dry run the same way it would fail the real run.

No operator step is required. To close the exposure without a DEK rotation, run the dry run, then
`upgrade-aad`, with the server stopped.
