# Modern Go

Moved verbatim from CLAUDE.md, section "Modern Go".

> Optional, blocked in sandboxed auto-mode sessions: the auto-mode classifier denies running a third-party module via `go run`, so the `go run github.com/JetBrains/go-modern-guidelines` command below does nothing there. The mechanical subset is enforced by the `modernize` linter in `.golangci.yml`.

Before editing a Go file, list the modern-Go guidelines that apply to it (no
truncation of the output):

```
go run github.com/JetBrains/go-modern-guidelines@v0.1.1 list --file-path <file>
```

Follow the applicable guidelines unless they would not compile or would change
behaviour; run `... explain <id>` (same command, `explain` instead of `list`)
when unsure. Existing code is not rewritten by hand: the `modernize` golangci-lint
linter (`.golangci.yml`) enforces the mechanical subset. Three modernize
analyzers are deliberately off there (`embedlit`, `stringsbuilder`, `newexpr`),
so do not introduce promoted-field literals, `new(x)` pointer-helper rewrites or
`strings.Builder` churn just because a guideline mentions them. In a sandboxed
session the Go sum database cache is read-only; run with
`GOPATH=<workspace>/.gopath GOMODCACHE=$HOME/go/pkg/mod` set. Guidelines:
JetBrains, Apache-2.0 (github.com/JetBrains/go-modern-guidelines).
