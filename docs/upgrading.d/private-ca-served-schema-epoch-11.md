## Private CA certificates are served (schema epoch 11)

**What changes.** `server.certificates.source: private-ca` now does what it says (ADR-126 §2.3):
the server creates a small private CA limited to `server.certificates.names` at its first start,
keeps the CA's issuer key in the new `tls_ca` table encrypted under the data encryption key,
serves both listeners a certificate from it (90 days, renewed 30 days before expiry without a
restart) and prints the CA fingerprint. Configs without `server.certificates`, or with another
source, behave exactly as before.

**First start in `private-ca` mode needs a passphrase source and an export path** (the default
`root_key: export` writes the root key, encrypted, to removable media and keeps no copy):
set `server.certificates.private_ca.root_key_export_path` to an absolute path on removable media,
and the passphrase in `KEYORIX_CA_ROOT_KEY_PASSPHRASE` (or `_FILE`) or a 0600 file named by
`root_key_passphrase_file`; or set `root_key: discard`. Without them the server refuses to start
(exit 78) and creates nothing. Later starts need neither; remove the passphrase source afterwards.
With several replicas on one PostgreSQL database, the first replica to start creates the CA
under the key-initialisation lock and the others use it.

**Schema epoch 11.** The `tls_ca` table is additive; the compatibility floor stays at 3, so an
older replica keeps booting during a rolling upgrade. An older binary ignores the table and serves
its listeners' own `tls.cert_file`/`key_file`: after a downgrade, `private-ca` is not served.
`admin restore` keeps its strict rule: an epoch-10 binary cannot restore a backup taken by this
release, although the change is only an added table.

**DEK rotation** (`admin encryption rotate`) re-encrypts the CA's issuer key with every other
encrypted column. `keyorix-server admin tls status` prints the CA's fingerprint and the export
location at any time, from the database, without the keys (`--ca-pem` prints the CA certificate).
