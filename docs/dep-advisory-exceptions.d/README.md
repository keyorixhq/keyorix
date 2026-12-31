# docs/dep-advisory-exceptions.d/ — one dependency-advisory exception per file

`.github/workflows/dep-advisories-scheduled.yml` runs `scripts/ci/depadvisories`
daily. It reads the published GitHub repository advisories of every direct
dependency of every shipped module and fails when an advisory's
`vulnerable_version_range` covers the version in `go.mod`. A row here lets one
such advisory pass until a date; it never widens anything else.

## When a row belongs here

Bump the dependency past the patched version instead whenever one exists. A row
is only for an advisory that has been reviewed and does not apply to Keyorix as
it uses the module (or has no fix yet and is mitigated), and only for a limited
time: when it expires the scan fails again and the review is repeated.

## Format

One `<GHSA-ID>.tsv` file per advisory, exactly one tab-separated row:

```
ghsa_id<TAB>module<TAB>expires<TAB>reason
```

- `ghsa_id`: the advisory id, matching the file name (`GHSA-xxxx-xxxx-xxxx`).
- `module`: the module path as it appears in `go.mod`. The row applies to that
  module only; the same advisory against another module still fails.
- `expires`: `YYYY-MM-DD`. From that day on the advisory fails the scan again
  (`EXPIRED`). Pick at most three months ahead.
- `reason`: why the advisory does not apply, and where the review is recorded.

Blank lines and lines starting with `#` are ignored. A malformed file, a file
name that does not match its id, or any other file than `*.tsv` and this README
makes the scan fail (exit 2). A row no advisory matches any more is listed as
`unused`; delete it.
