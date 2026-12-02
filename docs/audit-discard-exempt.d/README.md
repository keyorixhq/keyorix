# docs/audit-discard-exempt.d

Exemptions for `TestPostCommitAuditDiscardGuard_EveryHitIsFixedOrExempt`
(`internal/core/guards/post_commit_audit_discard_guard_test.go`, #4718): a core
function that commits a change through `c.storage` and then discards the result of
a post-commit audit writer. Fix the site instead when you can: move the change and
its row into `withAuditedMutation` (`withAuditedOrOwedMutation` for a revocation).

One file per exemption, one tab-separated row:

    key	reason	added_by	reviewed_by

- `key`: `(*Recv).Function#writer`, as the guard prints it.
- File name: the key with `(*` and `)` removed and `#` replaced by `__`, plus
  `.tsv`: `(*KeyorixCore).DisableMFA#writeAuditEventFull` lives in
  `KeyorixCore.DisableMFA__writeAuditEventFull.tsv`. The loader refuses any other.
- `reason`: one line: why the change is not security state, why its row is
  deliberately best-effort, or which session owns the fix (`owner: ...`).
- `added_by` / `reviewed_by`: the session or PR that added the row and the one
  that reviewed it; they must differ (the rule of `exempt_ledger_review_test.go`).

`TestPostCommitAuditDiscardGuard_NoStaleExemption` fails on a file whose key is no
longer a hit: the PR that fixes a site deletes its file.
