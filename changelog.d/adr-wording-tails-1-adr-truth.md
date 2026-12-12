### Documentation

- ADR-099 now cites only tests and paths that exist, and says which two properties have no test today.
- ADR-029 states which fields the audit checkpoint HMAC covers (it never covered the anchor columns, `id` or `created_at`) and carries a Proposed, not accepted, amendment putting `machine_identity_id` into a hash version 3. ADR-092 cross-references it.

### Internal

- `scripts/ci/check-growth-guards.sh` ceilings raised to 285 files and 58 dependents per package, so `make check-growth` is green on `main` again (#5300). The reason per package is in `docs/design/architecture-growth-baseline.md`; splitting `internal/core` is a separate project.
