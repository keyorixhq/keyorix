### Security

- Tests only, no behavior change: a forced two-replica Postgres interleaving now proves
  that an agent role grant and a role widening cannot both pass on each other's stale
  state, and the raw-storage-handle allowlist guard now records each allowlisted use by
  the storage method called, so swapping one raw read for another in an allowed file
  is caught.
