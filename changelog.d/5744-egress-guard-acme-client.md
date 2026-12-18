### Security
- **The egress inventory guard now treats the ACME client as an outbound site.** `TestEgressSitesAreInventoried` did not list `golang.org/x/crypto/acme` or `acme/autocert`, so a new file that ordered certificates from an ACME CA passed the guard with no allowlist row. Importing either package now counts as an outbound site. The files that already import them (`internal/acmecert/source.go`, `cache.go`, `eab.go`, and the legacy `server.http.tls.auto_cert` path in `server/tls_config.go`) now have allowlist rows under class E20. The inventory now lists `auto_cert` as a trigger for E20, and the per-site table gains row S33. No runtime behaviour changes.

### Testing
- `TestEgressScanner_FindsEachCallForm` gains an `acme` and an `acme/autocert` import case. Both fail without the new `clientImports` entries. `TestEgressSitesAreInventoried` was proven red against a throwaway (uncommitted) file importing `golang.org/x/crypto/acme`, and green without it.

### Documentation
- Corrected the `DataRetentionConfig` comment: the retention scheduler never purges audit events, but the explicit, audited admin purge endpoint (`POST /api/v1/admin/jobs/purge-audit-logs`) can remove them.
