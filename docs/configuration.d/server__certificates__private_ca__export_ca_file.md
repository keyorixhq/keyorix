### `server.certificates.private_ca.export_ca_file`

File path, default empty. When set, the private CA's public root certificate is also written
here (mode 0644), for example so nginx or Caddy and client machines can trust it. It contains no
secret. Only valid with `source: private-ca`.
