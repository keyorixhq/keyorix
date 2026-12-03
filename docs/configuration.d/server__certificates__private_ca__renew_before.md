### `server.certificates.private_ca.renew_before`

Duration, default `30d`. How long before a server certificate expires the private CA issues its
replacement. Same syntax as `server.certificates.private_ca.leaf_lifetime` (at most 100 years). Must be shorter than
the leaf lifetime, or the certificate would be renewed the moment it is issued.
Only valid with `source: private-ca`.
