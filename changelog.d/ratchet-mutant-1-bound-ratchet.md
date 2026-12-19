### Changed

- Test bounds registered in `docs/ratchet/bounds.tsv` (growth and ledger ceilings, the best-effort scan floors, the MySQL head cap) may only move the safe way: `TestBoundRatchet` compares them with the merge base and a weakening needs a row in `docs/ratchet/waivers.d` (report-only first). Guards gain mutant calibrations through `guardrules.Calibrate`; `docs/guard-mutants.d` lists them.
