### `server.certificates.names`

List of DNS names and IP addresses, default empty. The names clients type to reach the server,
and the single source of truth for the server's names. Required for `source: private-ca`,
`source: acme` (which needs at least one real DNS name, not only `localhost` or addresses) and
`source: byo` (the certificate is checked against every listed name); optional for `proxy`, and
validated whenever it is present.

Only exact names are accepted. A wildcard (`*.example.com`), a suffix (`.example.com`), a bare
`*`, an address with a zone or prefix length, the unspecified address, a name with non-ASCII
characters, and more than 32 entries are refused at start-up, because a private CA that could
sign for a whole domain could sign for names you never meant. `localhost`, `127.0.0.1` and `::1`
are always allowed in addition, so list them only when the server is reachable from this machine
alone; mixing them with real names is refused as ambiguous.

```yaml
server:
  certificates:
    names:
      - keyorix.lab.example
      - 10.20.0.5
```
