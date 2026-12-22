### Added
- **Auth event sequences exported as HTTP scenarios for DAST tools.** `scripts/fuzzing/learner2zap` turns the auth-FSM learner's model states and the ADR-temporal claims into 206 credential-free JSON scenarios (`docs/fuzzing/zap-scenarios/`), with a replay command; see `docs/fuzzing/learner-to-zap.md`. Test tooling only; no server change.
