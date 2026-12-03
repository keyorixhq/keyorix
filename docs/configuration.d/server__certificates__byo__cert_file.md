### `server.certificates.byo.cert_file`

File path, default empty. The server certificate chain (PEM) from your organisation's PKI.
Required, together with `server.certificates.byo.key_file`, for `source: byo`; start-up is
refused if either is missing. Only valid with `source: byo`.
