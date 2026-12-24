## API client secrets kept from old installs are re-sealed bound to their client ID

Current versions never write `api_clients.encrypted_client_secret`: API client creation stores
only a SHA-256 hash of the secret, and the admin-managed API-client issuance routes were removed.
The column is filled only on databases from installs that predate that removal. On those, the
next DEK rotation (`keyorix-server admin encryption rotate` or
`keyorix-server admin encryption auth-encryption rotate`), or
`keyorix-server admin encryption upgrade-aad` without rotating the DEK, re-encrypts each such secret with associated data naming its client ID, as legacy API token and
password-reset token rows (the only ones that exist, for the same reason) already are, so an encrypted secret copied onto another client's row no
longer decrypts. The rotation summary counts these rows under the legacy AAD upgrades.

Rows sealed the old way are still read until that rotation runs; no operator step is needed.
A rotation now refuses a row whose secret was copied from another client
(`failed to decrypt api_client id=N`): delete or clear that row's `encrypted_client_secret`
and run the rotation again.
