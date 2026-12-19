# xrv vs a strict XML-grammar check (XRV-DIFF-1)

Question: can `mattermost/xml-roundtrip-validator` (xrv v0.1.0; used at
`internal/saml/provider.go` `parseIDPMetadata`, and inside crewjam/saml on every
SAML response) be dropped in favour of a short strict document-grammar check?

Tests only; no product code changed. Files: `internal/saml/xrv_vs_strict_grammar_test.go`
(checker, three verdicts, `FuzzXRVvsStrictGrammar`, `TestXRVvsStrictGrammar_CorpusCounts`) and
`xrv_vs_strict_grammar_table_test.go` (`TestXRVvsStrictGrammar_KnownGapClasses`).

## What is compared

1. `xrv.Validate` (token round-trip fidelity).
2. `strictGrammarCheck` (test-only): `encoding/xml` `RawToken` plus explicit position checks:
   one balanced root, only whitespace/comments/PIs outside it, XML declaration only at byte 0,
   no directive/DOCTYPE, no `--` in comments, no duplicate attributes, well-formed names,
   valid UTF-8 / declared-encoding supported by the stdlib. Trailing comments and PIs are
   spec-legal Misc and are ACCEPTED (the product's own `validatePostedResponseHasNoEpilogue`
   is deliberately stricter on the response path).
3. `encoding/xml` full `Token()` walk to EOF.

Classes: (a) xrv accepts, strict rejects; (b) xrv rejects, strict accepts; (c) agree.
Self-check asserted: strict accepting what `encoding/xml` rejects is a failure (0 seen).

## Observed (deterministic run: 19 seeds + 20000 seeded mutations, ~11 s, Intel i7-6700, pve01)

| Class | Count | Minimized example | Meaning |
|---|---|---|---|
| a text-before-root | 2082 | `x` | no root / junk before root accepted by xrv |
| a text-after-root | 1106 | `<a/>x` | the known epilogue gap |
| a unbalanced-tokens | 1017 | `<a>` | xrv does not require balance |
| a directive-or-doctype | 659 | `<!/>` | DOCTYPE accepted |
| a duplicate-attribute | 480 | `<a x=""x="">` | xrv accepts duplicates (also stdlib) |
| a stdlib-syntax-or-encoding | 366 | `&\n` | bad entities / unquoted attrs / invalid UTF-8 etc. |
| a second-root-element | 311 | `<a/><a>` | |
| a empty-or-no-root | 65 | `` (empty) | |
| a xml-declaration-not-at-start | 29 | ` <?xml?>` | |
| a malformed-name | 21 | `<:>` | |
| b xrv round-trip error | 22 | `<a><![CDATA[]]></a>` | xrv false positive on valid XML (empty CDATA) |
| c agree | 13862 | | |

Counts are mutation-weighted, not a prevalence estimate. xrv accepted 2186 inputs that
`encoding/xml` itself rejects. Seeds: strict rejects every seed xrv rejects except the
empty-CDATA seed (class b, valid XML). The deterministic table
(`TestXRVvsStrictGrammar_KnownGapClasses`) pins what xrv does for trailing text/comment/PI,
leading text, text between roots, DOCTYPE and mixed encodings: xrv ACCEPTS all of those
except raw non-UTF-8 bytes (ISO-8859-1 byte, raw UTF-16), which it rejects.

Limits: the `-fuzz` run (150 s, `-parallel 2`) did only 33 execs (the per-worker fixture
build dominates; the target is slow to start, not tuned), so the fuzz engine added
almost nothing beyond the seeds; the counts above come from the deterministic test. No long
campaign, no real IdP traffic. The checker is a yardstick, not a validated XML 1.0
parser (e.g. it accepts `<a b="x"c="y"/>`, missing attribute whitespace).

## Open question for the owner

Drop xrv, wrap it with the strict checker, or keep as is?

Evidence only supports: the strict checker rejects every document class xrv rejects *except*
22 xrv false positives on valid XML (empty CDATA), and rejects much that xrv accepts
(trailing text, DOCTYPE, duplicate attributes, unbalanced tokens). This does NOT justify
recommending a drop: the corpus is small and mutation-based, the xrv mXSS-style round-trip
class was not independently exercised beyond what the mutator reached, and crewjam/saml
calls xrv internally regardless, so dropping it at `parseIDPMetadata` removes only one of
two call sites. "Wrap" is the option the evidence favours, in particular for the metadata
path, which has no epilogue guard of its own (the response path does).
