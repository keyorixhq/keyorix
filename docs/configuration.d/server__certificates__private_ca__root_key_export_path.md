### `server.certificates.private_ca.root_key_export_path`

File path, default empty. Where `server.certificates.private_ca.root_key: export` writes the
encrypted root key, normally on removable media. Used once, at the first start, when the CA is created:
it must then be an absolute path to a file that does not exist yet, outside the server's data
directories (the config file's, the SQLite database's and the key files' directories, and the
working directory). The file is written 0600, read back and decrypted before the CA is committed.
The passphrase comes from `KEYORIX_CA_ROOT_KEY_PASSPHRASE` (or `KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE`)
or from `root_key_passphrase_file`, never from a command-line argument or the config. Without a
path or a passphrase the CA is not created and the server refuses to start in `private-ca` mode.
Remove the passphrase source from the box after the first start. Refused together with
`root_key: discard`, which writes no export. Only valid with `source: private-ca`.
