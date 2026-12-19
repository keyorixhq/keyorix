### Testing

- New crash/fault oracle for multi-step core operations (`internal/fuzzutil/persist`, `docs/fuzzing/persist-oracle.md`). It injects an error or a crash at every storage call of create-project, create-secret, delete-secret, update-secret, request-access and revoke-sessions on an on-disk SQLite file, then reopens the file and checks atomicity, ack durability, crash-image consistency, the schema fixed point and the audit chain. `FuzzPersistSequence` fuzzes operation sequences and fault points. `faultstorage.FaultyStorage` gains an `OnFire` hook.
