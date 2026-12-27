# server/faultops INVARIANTS

Rules the storage-fault / audit-oracle fuzz and sweep harness must keep. This
package is **test-only** (every file is `_test.go`; no production code is built
from it). Its heaviest sweeps are security sweeps (fault injection, owed-audit
oracle, canary leaks); see `REGISTRY-ENTRIES.md` for how its exemption tables
are extended.

New invariants go in `INVARIANTS.d/INV-FAULTOPS-<slug>.md` (one per file), not
appended here.

Format: `INV-FAULTOPS-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)` (new entries as slug IDs, `INV-FAULTOPS-<kebab-slug>`).
(This package uses only slug-ID fragments under `INVARIANTS.d/`; this file
exists to declare the prefix and hold shared context.)
