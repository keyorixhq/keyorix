## `admin init` defaults to a private CA for localhost (ADR-126)

**What changed.** A new `keyorix-server admin init` with no `--certificates` flag and no
terminal used to write a self-signed `certs/server.crt` (and key). It now writes
`server.certificates.source: private-ca` for `localhost`, with the loopback bind and
`root_key: export`, and generates no certificate file. On a terminal init still asks; the
question no longer has answer 0 (the self-signed certificate) and takes 1 to 5. This
supersedes the earlier note that answer 0 is the default.

**Existing installs: nothing to do.** The server's defaults are unchanged: a `keyorix.yaml`
without a `server.certificates` block keeps serving its self-signed certificate, and
`admin init` run again on an existing config leaves it and `certs/` as they are.

**New installs and scripts.** The first server start of the new default refuses (exit 78)
until it has a root-key passphrase (`KEYORIX_CA_ROOT_KEY_PASSPHRASE`, or a 0600 file named by
`KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE` or `private_ca.root_key_passphrase_file`) and
`server.certificates.private_ca.root_key_export_path` (an absolute path to a new file outside
the data directory, on removable media), or `root_key: discard`. It then prints the CA
fingerprint; clients trust the CA once:

```bash
keyorix-server admin tls status --ca-pem > ca.pem
openssl x509 -in ca.pem -noout -fingerprint -sha256   # compare with the server's banner
export KEYORIX_CA_FILE=$PWD/ca.pem                    # or: keyorix login --ca-fingerprint SHA256:...
```

Serving other hosts needs `--certificates private-ca --name <dns-or-ip>` (repeatable). A
script that runs plain `admin init` and then reads `certs/server.crt` must pass
`--certificates self-signed` to keep that behaviour; the flag is init-only and writes exactly
what earlier releases wrote. Releases before this one refuse the flag
(`unknown flag: --certificates`, or `--certificates must be one of ...`) before they write
anything, so a script that supports both can fall back to plain `admin init` on that error.
`--tls-dns-name` alone still writes the self-signed certificate, as before.
