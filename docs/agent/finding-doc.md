# Writing a FINDING doc

Moved verbatim from CLAUDE.md, section "Writing a FINDING doc".

A FINDING doc is a narrative record of a confirmed bug — what it is, how it was found,
how to reproduce it, and (once fixed) what test proves it stays fixed. Use the template
at `docs/findings/TEMPLATE.md`. Filename: `docs/findings/YYYY-MM-DD-FINDING-<slug>.md`.

**Required field: `**Regression test:**`** — name the one canonical Go test function
that proves the bug is fixed and will stay fixed:

```
**Regression test:** `TestFunctionName` (`path/to/package`)
```

where `path/to/package` is the package directory relative to the repo root
(e.g. `server/http`, `internal/core`). If no deterministic test applies (a contained
third-party-library bug with no Keyorix code change, a process-only finding), use:

```
**Regression test:** N/A — <reason>
```

`TestFindingRegressionTests_NamedTestsExist` (`internal/docsdrift`) verifies every
doc that carries this field: every named `Test…`/`Fuzz…` function must exist in the
stated package, an N/A must give a reason, and a near-miss spelling of the field is an
error. It does **not** verify the test passes (CI's job) or that the test actually
exercises the specific bug (the author's job). This is a traceability aid, not an
automatic test generator — a human still writes the assertions.

**Optional field: `**KFZ id:**`** — include only for findings that originated in or
were cross-filed to the keyorix-private fuzz-corpus registry. Omit for internal Keyorix
findings (the common case).

Every FINDING doc dated 2026-11-27 or later (by its filename) must carry exactly one
`**Regression test:**` line; the checker fails one that does not. Older FINDING docs
without the field are grandfathered (skipped and counted in the test log). Do not
retroactively add the field to every old doc — only add it when you have a verified
test name to put there.
