### `server.certificates.private_ca.root_key_export_path`

File path, default empty. Where `server.certificates.private_ca.root_key: export` writes the
encrypted root key, normally on removable media. Required for the CA to be created in `export`
mode; it must not be inside the server's data directory. Only valid with `source: private-ca`.
