### Changed

- The package table in `docs/INVARIANTS.md` no longer carries per-package invariant counts, so two pull requests that each add an invariant to the same package can no longer merge cleanly into a stale count and fail the merge queue. The table keeps one `| package | file |` row per package; `scripts/gen-invariants-index.sh --counts` prints the Invariants / Guarded / UNGUARDED counts computed from the tree, and `internal/docsdrift` checks them (and that every package with an `INVARIANTS.md` or `INVARIANTS.d/` fragments has exactly one row) at test time.
