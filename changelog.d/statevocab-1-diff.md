### Added

- `scripts/fuzzing/statevocab`: a go/types scan of enum-like state vocabularies (named integer or string types, and string fields named *Status or *State), their assignment sites and guards, compared against the states the ADRs and models name. The classified report is `docs/fuzzing/statevocab.md`; it also lists the state variables a state-feedback fuzzer would need.
