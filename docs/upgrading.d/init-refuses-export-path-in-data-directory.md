## `admin init` refuses a root-key export path inside the data directory

`keyorix-server admin init --certificates private-ca --root-key-export-path <path>` now applies at
init the rule the server applies at its first start: the export may not be inside the server's own
data directories (the directory of the config file, the working directory and the key directory
`keys/`), and may not already exist. Before, init accepted such a path, wrote the config, and the
server then refused to start:

    Error: --root-key-export-path refused, nothing was written: server.certificates.private_ca.root_key_export_path (<path>) is inside the server's data directory <dir>: the root key must leave this box; write it to removable media

What changes for you:

- A script that passes an export path inside the install directory now fails at `admin init` (exit 1,
  nothing written) instead of at the first server start. Point it at removable media or another
  location off the box, as before.
- A path on removable media, outside those directories, is accepted exactly as before.
