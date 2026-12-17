### Added
- **`keyorix-migrate --ca-file` / `KEYORIX_CA_FILE`.** A Keyorix server with a private CA or a self-signed certificate can now be trusted with a CA file instead of the `SSL_CERT_FILE` workaround: the server's certificate is checked against exactly that file (the same variable the `keyorix` CLI reads). A missing, empty, key-bearing or group/world-writable file is refused. There is no option to skip TLS verification.

### Changed
- **`keyorix-migrate vault` dry run exits non-zero when it found errors** and ends its output with `N errors, nothing written` (a clean dry run still exits 0 and prints the `--apply` hint), so `keyorix-migrate vault ... && keyorix-migrate vault ... --apply` stops at a bad plan.
- **The migrate token preflight names the missing scope.** It now requires both `secrets.read` (the plan looks every name up, dry run included) and `secrets.write`, and the error says which one the token lacks.
- **`keyorix system init` names `KEYORIX_BOOTSTRAP_TOKEN_FILE`** in its help, in the `--bootstrap-token` warning and, after a successful init that used a bootstrap token, in its output, as the way to pass the token without a command line.
