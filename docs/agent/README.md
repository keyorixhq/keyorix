# docs/agent: long-form guidance for coding agents

`CLAUDE.md` is loaded into every agent session and stays in context for the whole
session, so it keeps only the one-line rules. The long explanations, incidents, worked
examples and rarely used procedures live here and are read only when the trigger applies.
The text in these files was moved verbatim from `CLAUDE.md`; no rule changed.

| File | Read it when |
|---|---|
| `git-pr-conventions.md` | an ADR's cited PR number does not check out; judging whether a "Merged" PR reached `main`; ending a session with unpushed work; `scripts/git-write-guard.sh` blocks a git command; adding a changelog fragment or a config/upgrade doc fragment |
| `core-principle.md` | you add a guard, check, generator or a claim in docs |
| `engineering-lessons.md` | you write or review a test or guard, a fix for a race/lock/authz ceiling, or conclude a route is reachable or unreachable |
| `finding-doc.md` | you write a finding document under `docs/findings/` |
| `security-closures.md` | you close a security fix or add a row to `docs/adr-conformance-enforced.tsv` |
| `ledgers-and-registries.md` | you add a row to a shared ledger or a test registry table |
| `generated-conflicts.md` | before editing a `*_generated.go` file or resolving a conflict in `internal/faultstorage/faulty_storage_generated.go` |
| `modern-go.md` | you want the optional modern-Go guideline lookup (blocked in sandboxed auto-mode sessions) |
| `code-scanning-alerts.md` | you triage or dismiss a code-scanning alert |
| `owner-reports.md` | you write a final report to the owner |
