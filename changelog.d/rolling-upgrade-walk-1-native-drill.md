### Testing

- New drill `scripts/drills/rolling-upgrade-native.sh` (PostgreSQL only). It runs v0.97.0 and the
  current build as two native replicas on one database and pins what each replica answers: shared
  secret reads and writes, full verification and checkpoints through each, the #6330 purge window
  with anchor publication on, sessions and tokens across replicas, and the old instance's restart.

### Documentation

- A new upgrade note covers replicas left on v0.97.0 during a rolling upgrade. They answer secret
  reads and changes with 500, not the 503 §6zzo stated. Their verification reads the chain as
  BROKEN before any purge, and it makes the new replicas refuse checkpoints (409) until a full
  verification runs on one of them. The runbook, `docs/SELF_HOSTING.md` and the published-anchors
  note cite the drill legs.
