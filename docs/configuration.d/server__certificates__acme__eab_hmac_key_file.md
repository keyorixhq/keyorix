### `server.certificates.acme.eab_hmac_key_file`

File path, default empty. A file holding the external account binding HMAC key, for an ACME CA
that requires binding. The key is a secret: keep the file readable by its owner only. Set it
together with `server.certificates.acme.eab_key_id_file`. Only valid with `source: acme`.
