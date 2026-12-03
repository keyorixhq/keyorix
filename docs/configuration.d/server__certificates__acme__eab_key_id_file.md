### `server.certificates.acme.eab_key_id_file`

File path, default empty. A file holding the external account binding key id, for an ACME CA that
requires binding. Set it together with `server.certificates.acme.eab_hmac_key_file`; one without
the other is refused at start-up. Only valid with `source: acme`.
