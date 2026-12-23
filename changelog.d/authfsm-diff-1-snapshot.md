### Testing

- The learned auth state machine is now a regression oracle: each learn is recorded as a canonical snapshot (`internal/fuzzutil/mealy`), compared with the committed baseline `server/http/testdata/auth_fsm_snapshot.json` by `scripts/fuzz/auth-fsm-diff.sh`, and reported as changed transitions grouped by symbol. Two oracles on the same harness run in every CI pass: same-class-same-effect over account states and derived credentials, and agreement between the cached HTTP, storage HTTP and gRPC paths. See `docs/fuzzing/auth-fsm-diff.md`.
