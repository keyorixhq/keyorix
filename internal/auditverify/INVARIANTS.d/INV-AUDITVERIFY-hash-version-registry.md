- **INV-AUDITVERIFY-hash-version-registry** The independent verifier carries its own copy
  of the audit hash version registry and agrees with the server's byte for byte (golden
  vectors) and verdict for verdict, with the same first broken row (differential matrix,
  SQLite and Postgres): NULL is legacy, 3 hashes `machine_identity_id`, any other value
  is BROKEN, a NULL row after a versioned row is BROKEN, and a version on an unchained
  row is BROKEN. A database or archive without the `machine_identity_id` or
  `hash_version` column reads them as NULL, so an old archive verifies on the legacy
  path. Why: the offline verifier must not accept what the server rejects, nor the
  reverse. Guard: `TestHashVersion_GoldenVectorsMatchStore`,
  `TestHashVersion_DifferentialMatrix`, `TestHashVersion_ArchiveWithoutTheColumns`,
  `TestDifferential_MachineIdentityIDIsHashed`.
