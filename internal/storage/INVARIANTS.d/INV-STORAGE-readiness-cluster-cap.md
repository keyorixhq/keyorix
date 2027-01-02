- **INV-STORAGE-readiness-cluster-cap** A replica's presence row is marked overloaded only inside
  `ReplicaPresence.TryMarkOverloaded`'s transaction, which holds `LOCK TABLE replica_presence IN
  SHARE ROW EXCLUSIVE MODE` and allows it only while at least one other replica is live (a row
  newer than 15 s by the database's `now()`) and, counting this replica, fewer than half of the live
  replicas are overloaded. Concurrent decisions from independent connections cannot both pass on the
  same count, and a stale overloaded row does not count. Every `ReplicaPresence.Beat` re-checks the
  same condition, and an overloaded replica for which it no longer holds (replicas went away while
  it was overloaded) reports ready at that beat and rewrites its row without the flag; a replica
  whose readiness loop stops deletes its row (`Leave`). `NewReplicaPresence` returns nil on
  anything but PostgreSQL, so a SQLite server has no cap and never reports overloaded. Why: ADR-142
  section 8 (readiness must not take half or more of the live replicas out of service, nor empty a
  single-node deployment). Guard: `replica_presence_test.go:TestReadiness_ClusterCapKeepsHalfReady` (3 and 5
  independent connections, concurrent ticks; pg-gated), `TestReadiness_NeverOverloadedAlone`
  (SQLite always, PostgreSQL pg-gated), `TestReadiness_CapUnreachableStaysReady` (an unreachable,
  stalled or hanging cap keeps the replica ready), `TestCapAllows_FewerThanHalf`,
  `replica_presence_shrink_test.go:TestReadiness_ClusterShrinkKeepsAReadyReplica` (pg-gated: 5 of 5
  flooded, the 3 ready replicas go away, no live replica stays overloaded; one goes away, 1 of 4
  stays; a stopped replica's row is gone). **Not covered**: a replica that is killed (no `Leave`),
  or whose presence row is fresh but whose process is wedged, still counts as live for up to 15 s,
  and an overloaded replica notices a shrink only at its next beat (up to 5 s): in that window the
  cap can be exceeded.
