## DEK rotation protocol 3: never rotate with an older admin binary after this release has served the database

The DEK rotation now re-encrypts the private CA's issuer key (`tls_ca`, `server.certificates.source:
private-ca`) together with the other encrypted rows, and the rotation protocol recorded in
`system_metadata` (`dek.rotation_protocol`) is now 3 (#5097). The first start of this release raises it
from 2 to 3; it is never lowered.

- Do not run an older `keyorix-server admin encryption rotate` (an N-1 admin image, a pinned older
  release in a job or CI step) against a database a newer server has touched. A protocol-2 binary that
  reads the marker refuses with `this database records DEK rotation protocol 3 ..., this binary
  implements 2` and changes nothing; run the rotation with the servers' version. Binaries older than
  the marker (v0.96.x) do not read it at all: the rule in `docs/operator/key-rotation-runbook.md`
  ("never rotate with an older admin binary than the servers") still applies to them.
- What the refusal prevents: a protocol-2 rotation skipped `tls_ca`, deleted the old DEK and left the
  issuer key sealed under a key that no longer exists. Every `private-ca` replica then refused to start,
  and with `root_key: discard` the CA could not be recovered.
- Nothing to do for a database that was last served by an older release: the new binary rotates it
  (recorded protocol absent or 2, with or without a `tls_ca` table) and records 3.
- `admin restore` refuses a target recorded at 3 with an older binary in the same way (UPGRADING §6zs).
