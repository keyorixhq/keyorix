### Testing
- **Spec-derived fuzz seeds.** `scripts/fuzzing/seeds` emits deterministic, small `go test fuzz v1` seeds from SMT witnesses, the ADR temporal claims and the transition cover of an access model, for six fuzz targets; written outside `testdata` unless `-into-testdata -only <Target>` is given. See `docs/fuzzing/seed-enrichment.md`.
