- **INV-STORAGE-readiness-cluster-cap** A replica's presence row is marked overloaded only inside
  `ReplicaPresence.TryMarkOverloaded`'s transaction, which holds `LOCK TABLE replica_presence IN
  SHARE ROW EXCLUSIVE MODE` and allows it only while at least one other replica is live (a row
  newer than 15 s by the database's `now()`) and, counting this replica, fewer than half of the live
  replicas are overloaded. Concurrent decisions from independent connections cannot both pass on the
  same count, and a stale overloaded row does not count. `NewReplicaPresence` returns nil on
  anything but PostgreSQL, so a SQLite server has no cap and never reports overloaded. Why: ADR-142
  section 8 (readiness must never take the cluster below half its replicas, nor empty a single-node
  deployment). Guard: `replica_presence_test.go:TestReadiness_ClusterCapKeepsHalfReady` (3 and 5
  independent connections, concurrent ticks; pg-gated), `TestReadiness_NeverOverloadedAlone`
  (SQLite always, PostgreSQL pg-gated), `TestReadiness_CapUnreachableStaysReady` (an unreachable,
  stalled or hanging cap keeps the replica ready), `TestCapAllows_FewerThanHalf`. **Not covered**:
  a replica whose presence row is fresh but whose process is wedged still counts
  as live for up to 15 s.
