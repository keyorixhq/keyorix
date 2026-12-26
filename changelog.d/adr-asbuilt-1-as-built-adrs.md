### Documentation
- **ADR-136, ADR-137, ADR-138: as-built ADRs (Proposed).** `docs/adr-136-backup-and-restore.md` describes what a backup archive holds, what a backup refuses and what a restore may install. `docs/adr-137-password-hashing.md` describes bcrypt at cost 12 through `internal/kdfmeter`, the cost-16 ceiling on stored hashes, timing equalisation and password history. `docs/adr-138-key-set-integrity.md` describes the KEK and DEK epochs, the DEK rotation protocol number, the key-set manifest (not authenticated) and `rotate-kek` (re-wraps the DEK, does not revoke). Each rule names the test that pins it. The open points are listed for decision; none is decided.

### Testing
- No code or test change. `go test ./internal/docsdrift/`, `scripts/check-adr-numbers.sh`, `scripts/check-adr-conformance.sh`, `scripts/gen-invariants-index.sh --check` and `scripts/changelog-assemble.sh --check` pass.
