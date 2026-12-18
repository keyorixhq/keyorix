# XRV-DIFF-1 report

Assumptions: strict checker accepts spec-legal trailing comments/PIs (the product epilogue guard rejects them separately); "full decode" = Token() walk to EOF. Report copy also at /mnt/data/wave8/out/XRVDIFF1-REPORT.md.

Verdict functions (internal/saml/xrv_vs_strict_grammar_test.go): `xrvVerdict` (xrv.Validate), `strictGrammarCheck`, `stdlibFullDecode`; `judge` combines them.
Tests: `FuzzXRVvsStrictGrammar`, `TestXRVvsStrictGrammar_CorpusCounts`, `TestXRVvsStrictGrammar_KnownGapClasses` (+ subtests). Doc: docs/fuzzing/xrv-vs-strict-grammar.md.

Disagreement classes (19 seeds + 20000 seeded mutations, ~11 s, i7-6700 pve01):
- (a) xrv accepts / strict rejects: text-before-root 2082, text-after-root 1106 (known epilogue gap), unbalanced 1017, DOCTYPE/directive 659, duplicate attribute 480, stdlib syntax/encoding 366, second root 311, no root 65, xml-decl not at start 29, malformed name 21.
- (b) xrv rejects / strict accepts: 22, all empty CDATA (xrv false positive on valid XML; EXPECTED-DIFFERENCE).
- (c) agree 13862. xrv accepts but encoding/xml rejects: 2186. strict-accepts-but-stdlib-rejects: 0.
Classification: HARDENING candidates (xrv gaps); no reachability trace to a live keyorix caller was done beyond reading provider.go (response path has its own epilogue guard; metadata path parseIDPMetadata has none) -> CANDIDATE only, TODO-ISSUE (LEFTOVERS).

Fuzz run: 150 s, -parallel 2, only 33 execs (slow worker startup); counts come from the deterministic test. Not verified: long campaign, real IdP traffic, full XML 1.0 conformance of the checker, red/green of the checker beyond the pinned table (table asserts both verdicts per row, fails if xrv behaviour changes).
Recommendation: do not drop; wrap is favoured; owner decides.
Production-fix proposal (issue-ready, TODO-ISSUE): apply a strict grammar pre-check in parseIDPMetadata before xrv.Validate.
No go.mod/product changes.

XRV-DIFF-1 DONE (no PR)
