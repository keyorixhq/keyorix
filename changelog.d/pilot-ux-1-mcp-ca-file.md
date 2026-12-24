### Fixed
- **keyorix-mcp reads KEYORIX_CA_FILE.** A server with a private CA no longer fails with "certificate signed by unknown authority": set `KEYORIX_CA_FILE` to the CA PEM, as for the `keyorix` CLI. A TLS unknown-authority failure now names the variable. Closes #5981.
