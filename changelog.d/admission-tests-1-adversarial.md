### Testing
- **Adversarial tests for the ADR-142 admission limit.** Every `/api/v1` route and gRPC
  method is walked with the limit saturated: narrowing and emergency operations (and their
  late-resolved spellings) are always served, every other route follows the Normal default
  and is refused with one correctly labelled counter. Accounting under race (cancel, timeout,
  panic, client disconnect while queued) returns every slot and gauge to zero; config edges,
  a disabled limit (a true no-op) and a reload are covered. New `internal/admission`
  invariants: `INV-ADMISSION-accounting-returns-to-zero`, `INV-ADMISSION-unclassified-is-normal`,
  `INV-ADMISSION-disabled-is-a-no-op`, `INV-ADMISSION-one-counter-per-refusal`.
