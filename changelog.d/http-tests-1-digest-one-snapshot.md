### Testing
- **The HTTP authorization walks take one database digest per database change instead of two per route call.** The dead-credential and write-route walks re-read all 75 tables only when the database has committed since the last digest. The new `TestAWDigestCacheMatchesFullDigest` pins that the cached digest equals a full one on SQLite and PostgreSQL. No behaviour changed.
