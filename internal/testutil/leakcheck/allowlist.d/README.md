# leakcheck allowlist fragments

Known benign background goroutines. One file per entry, one row per file:
`<fully qualified function name><TAB><one-line reason>`, named `<slug>.tsv` where the
slug is the function name with each run of non-alphanumerics replaced by `_`
(`leakcheck.LoadAllowlist` rejects a file whose name does not match its key).

goleak matches the name exactly against any frame; the goroutineleak profile matches
it as a substring of the stack text. An entry without a reason fails the run. Add
entries only after triage (docs/testing/leakcheck.md).
