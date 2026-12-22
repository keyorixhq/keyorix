### Testing
- **Fuzz target kill-rate has a place to be stored.** `scripts/fuzzing/kill-rate.tsv` is a sidecar to `targets.d/` (mutants, killed, survivors by class, measured-at, tool sha, operators per target); the target files and `BUDGET.tsv` are unchanged. The format is described in `docs/fuzzing/kill-rate.md`; the file has no rows until a health run is stored.
