### `server.certificates.private_ca.ca_lifetime`

Duration, default `5y`. How long the private CA's root and issuer certificates are valid. Same
syntax as `server.certificates.private_ca.leaf_lifetime`, at most 100 years in every spelling. Must be longer than the leaf lifetime:
a certificate cannot outlive the CA that signed it. Changing it later does not extend a CA that
already exists. Only valid with `source: private-ca`.
