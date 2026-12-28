### Testing

- A two-replica PostgreSQL test now proves the #6027 guard end to end through core: a replica that appends audit rows without `hash_version` gets the audit-outage error (HTTP 503 `audit_unavailable`) from an audited change, the change rolls back, and the upgraded replica on the same database keeps working with the chain VALID. Guarded by `TestAuditHashVersion_OlderReplicaMutationFailsClosed_UpgradedReplicaUnaffected_Postgres` (`internal/core`).
