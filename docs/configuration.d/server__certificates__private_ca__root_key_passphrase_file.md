### `server.certificates.private_ca.root_key_passphrase_file`

File path, default empty. A file holding the passphrase that encrypts the exported root key, for a
start with no terminal. It must be readable by its owner only (mode 0600). The environment
variable `KEYORIX_CA_ROOT_KEY_PASSPHRASE` is the alternative source. The passphrase is never a
command-line argument and never a value in the config file. Refused together with
`root_key: discard`, which writes no export. Only valid with `source: private-ca`.
