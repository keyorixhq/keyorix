# http-timeout-allowlist.d

Deliberate exceptions to `TestE2EHTTPCallsHaveATimeout` (scripts/e2e/guards).

One file per exception, `<slug>.tsv`, holding one row:

    <file><TAB><kind><TAB><reason>

`file` is repo-root-relative and slash-separated; `kind` is the finding text, e.g.
`http.Get` or `http.Client{} without Timeout`; `reason` must be non-empty. `#` lines
and blanks are skipped. A row that matches nothing fails the guard, so delete the file
when the code is fixed. The directory is empty today: every harness call is bounded.
