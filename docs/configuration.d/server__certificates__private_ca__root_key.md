### `server.certificates.private_ca.root_key`

`export` or `discard`, default `export` (an absent value is `export`, never `discard`). What
happens to the private CA's root key once the issuer certificate is signed.

- `export`: the root key is written only as a passphrase-encrypted file at
  `server.certificates.private_ca.root_key_export_path` (put it on removable media), and exists
  nowhere else. Keep that file: it is what lets you replace the issuer or re-issue the CA later.
  The passphrase comes from `server.certificates.private_ca.root_key_passphrase_file` or the
  `KEYORIX_CA_ROOT_KEY_PASSPHRASE` environment variable.
- `discard`: the root key is destroyed and cannot be recovered; replacing the CA then means
  creating a new one and re-trusting it on every client. Choose it only deliberately.

Any other value is refused at start-up. Only valid with `source: private-ca`.
