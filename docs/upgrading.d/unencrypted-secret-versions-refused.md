## Secret versions stored without encryption are no longer readable when encryption is enabled

With `storage.encryption.enabled: true`, a secret version whose stored value is not encrypted (its
encryption metadata is empty) is no longer returned. A read, rollback, render or certificate
inspection of that version fails with `secret version <id> is not encrypted; encryption is enabled`,
and a DEK rotation (`keyorix-server admin encryption rotate`) stops with `secret version <id> is not encrypted`
instead of a deserialize error. Installs without encryption are not affected.

Installs that ran v0.87.4 or earlier with encryption enabled may hold such old secret versions;
those versions are no longer readable. To recover, re-create the secret value (write a new version
of the secret, or delete and re-create it); the new version is stored encrypted. A DEK rotation that
stops on such a row names its id; remove or replace that version, then rotate again.
