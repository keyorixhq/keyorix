### `server.certificates.private_ca.root_key_export_path`

File path, default empty. Where `server.certificates.private_ca.root_key: export` writes the
encrypted root key, normally on removable media. Keep it outside the server's data directory.
Start-up validation does not check this path yet (neither that it is set nor where it points);
that check comes with the private CA itself, which will need it to create the CA in `export` mode.
Refused together with `root_key: discard`, which writes no export. Only valid with
`source: private-ca`.
