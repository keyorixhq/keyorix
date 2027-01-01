- **INV-CORE-audit-purge-refuses-older-replica** An audit purge refuses with `ErrOlderReplicaLive` (HTTP 409)
  before it writes any row or anchor while another replica in the `server_replicas` registry, seen within
  `replicaLiveTTL` of the database clock, runs an older build (lower schema epoch, or at the same epoch an
  older release tag or a version that cannot be ordered); a registry that cannot be read refuses it too
  (fail closed). A core without a replica identity neither registers nor checks. Why: the `v4p` retention
  anchor cannot be parsed by an older replica, which then reads the chain as BROKEN (#6330). Limit: a replica
  built before the registry never heartbeats and is invisible (`docs/upgrading.d/replica-registry.md`).
  Guard: `audit_purge_older_replica_test.go` (`TestPurgeAuditLogs_RefusedWhileOlderReplicaLive`,
  `TestPurgeAuditLogs_RefusedWhenRegistryUnreadable`, `TestPurgeAuditLogs_RunsWhenNoOlderReplicaIsLive`,
  `TestReplicaOlderThan`).
