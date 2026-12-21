### Testing
- Add `scripts/fuzzing/triangulate` and `TestTriangulate_*`: every pairwise disagreement between the ADR claim table, the intended auth model, the committed learned snapshot and the formal-model text is listed in `docs/fuzzing/triangulation.md` and held by an allow-list (`docs/fuzzing/triangulation-allow.d/`) that fails on a new or a resolved disagreement.
