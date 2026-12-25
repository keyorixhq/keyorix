## API client secrets kept from old installs are re-sealed bound to their client ID

Current versions never write `api_clients.encrypted_client_secret`: API client creation stores
only a SHA-256 hash of the secret, and the admin-managed API-client issuance routes were removed.
The column is filled only on databases from installs that predate that removal. On those, the
next DEK rotation (`keyorix-server admin encryption rotate` or
`keyorix-server admin encryption auth-encryption rotate`), or
`keyorix-server admin encryption upgrade-aad` without rotating the DEK, re-encrypts each such secret with associated data naming its client ID, as password-reset tokens
(and, on those same pre-removal databases, any leftover API tokens) already are, so an encrypted
secret copied onto another client's row no longer decrypts. Password-reset tokens are likewise
legacy-only: no current code path creates a `password_resets` row, so they exist only on databases
that kept one from an older version. Once the `service_accounts_purge_v1`
marker reads `empty` (see "Legacy service-account tables are checked at every start"), the
database holds no API clients or API tokens and this does not apply to it. The rotation summary counts these rows under the legacy AAD upgrades.

Rows sealed the old way are still read until that rotation runs; no operator step is needed.
A rotation now refuses a row whose secret was copied from another client
(`failed to decrypt api_client id=N`): delete or clear that row's `encrypted_client_secret`
and run the rotation again.
