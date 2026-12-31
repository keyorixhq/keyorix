# scripts/ci/growth-ceilings.d/ — one growth-ceiling row per package

**A new package row, or a change to an existing one, goes in this directory, not in
`scripts/ci/growth-ceilings.tsv`.** Each `*.tsv` file holds exactly one row in the format of
the flat file (`package`, `max_files`, `max_dependents`, `reason`, tab-separated; see the
header of `growth-ceilings.tsv`). Name the file after the package with `/` replaced by
`__`: `internal/core` -> `internal__core.tsv`, `server/http/handlers` ->
`server__http__handlers.tsv`.

Why: the flat file was edited by 7 of 184 PRs merged 2026-12-22..12-31. A fragment per package
means two PRs that raise two different packages touch two different files.

Reader: `scripts/ci/growth_measure.py` `load_ceilings`, run by `scripts/ci/check-growth-guards.sh`,
reads the flat file PLUS every `*.tsv` here (dual-read). It fails (exit 2, a tool error, never
green) on a package that appears twice (flat file and fragment, or any other pair), on a fragment
holding anything but one row, on a fragment not named after its package, and on a `*default` row
in a fragment (it stays in the flat file). Every row needs a reason, as before.

Ratchet: `check-growth-guards.sh --ratchet [REF]` reads the flat file and the fragments at REF
and compares the merged rows by package, so a raised fragment needs a NEW reason text compared
with the same package at the base ref, wherever the base kept it. Deleting a fragment of a package
that still exists raises its ceiling to the `*default` row and fails the same way.

The existing rows were moved here, byte for byte, by
`scripts/ledgers/migrate-growth-ceilings-to-fragments.sh` (run it only when no open PR edits the
flat file; it is idempotent). `check-growth-guards.sh --self-test` covers the dual-read, the
duplicate-package failure and the ratchet on a fragment.
