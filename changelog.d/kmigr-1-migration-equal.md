### Testing

- The upgrade-versus-fresh schema oracle now also compares triggers, views and partial-index definitions, with a red proof for a missing trigger; the migration equivalence oracle is documented in `docs/fuzzing/migration-equal.md`.
