## A machine identity's secret-name listing is audited

**What changes.** Each call by a machine identity to `GET /api/v1/secrets`, gRPC `ListSecrets`,
`GET /api/v1/agent/access`, `GET /api/v1/dynamic-secrets/configs`, gRPC
`DynamicSecretService.ListConfigs` or `GET /api/v1/projects/{id}/drift` writes one
`machine_identity.names_listed` audit row. The row records the identity, the project and
environment (or the number of scopes for the agent access view), the number of names returned,
whether the list was cut and the client claim (`X-Keyorix-Client`). It records no secret or config
names. A user's listing writes no row. `insecure_audit_skip_reads` does not suppress it.

**What to do.** Expect one additional audit row per machine listing call, for example from
`keyorix-mcp` or a CI job that lists before it reads. Rows are not coalesced: a machine identity
that polls a listing endpoint grows the audit table by one row per poll, so size audit retention
for it or reduce the polling. Search them with
`keyorix audit search --action machine_identity.names_listed`.
