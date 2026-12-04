# generic-markers-exempt.d

Entries whose `MARKERS` is a generic failure banner when TARGETS-MARKERS-LINT-1 was
added (`scripts/ci/fuzz_markers_lint_test.go`). One file per entry, one row each:

    <path relative to scripts/fuzzing><TAB><reason>

The file name is the path with `/` replaced by `__`, plus `.tsv`
(`oracle-health/entries.d/x.conf` -> `oracle-health__entries.d__x.conf.tsv`). The
loader fails on a name that does not match its row's path, on a file with more than
one row, and on a duplicate path.

A ratchet: narrow an entry's `MARKERS` to the check its plant trips and delete its
file; never add one. Each PR touches only its own file, so two PRs never collide on a
shared list.
