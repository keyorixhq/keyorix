## Private CA rotation, and two roots in export_ca_file while one is staged

Installs with `server.certificates.source: private-ca` can now replace their CA with
`keyorix-server admin tls rotate-ca` (staged by default; see its `--help`). While a rotation is
staged, `server.certificates.private_ca.export_ca_file` and `admin tls status --ca-pem` hold two
PEM certificates, the current root first and the next one second, so clients trust both before the
switch. A tool that reads that file and expects exactly one certificate must accept a bundle. After
`rotate-ca --activate` the file holds the new root only (from the next start).

A server that refuses to start because its configured names no longer match its CA now names the
fix: `keyorix-server admin tls names add|remove` stages a CA for the new names and
`admin tls rotate-ca --activate --confirm` switches to it.
