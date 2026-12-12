### Security
- **API client secrets are bound to their client ID.** `api_clients.encrypted_client_secret`
  (written only by installs that predate the removal of the API-client issuance routes) is now
  sealed with associated data `keyorix:apiclient:v1:<client_id>`, like API tokens and
  password-reset tokens; before, a database-write attacker could copy one client's encrypted
  secret onto another client's row. The DEK sweep re-seals legacy rows (counted as legacy AAD
  upgrades) and verifies them under the AAD; a legacy row is still read until then.

### Testing
- `TestAPIClientSecretSweep_LegacyRowResealedWithClientIDAAD` and
  `TestAPIClientSecretSweep_TransplantedSecretRefused` (`internal/encryption`) fail before this
  change (the sweep left the secret without AAD and re-sealed a transplanted secret as the other
  client's). `TestClientSecret_BoundToClientID` and `TestClientSecret_LegacyRowReadThenResealed`
  cover the `AuthEncryption` methods, including the legacy no-AAD read.
