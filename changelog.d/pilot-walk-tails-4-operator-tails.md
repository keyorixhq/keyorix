### Fixed
- **`keyorix request review` no longer prints "rejectd".** When re-fetching the request after a reject fails, the error now reads "was rejected" (and "was approved" for approve) ([#6126](https://github.com/keyorixhq/keyorix/issues/6126)).
- **`keyorix-migrate vault --apply` summary counts what was written.** An item whose write failed (HTTP 429, 413, a 5xx, a network error) is counted under `error` instead of the `create` or `update` it was planned as, so `0 error` on the summary line means every item was written; the `toolarge` notice is kept ([#6118](https://github.com/keyorixhq/keyorix/issues/6118)).
- **`keyorix-migrate aws|gcp|azure --apply` counts what was written and exits non-zero on a failed write.** The cloud migrators now end through the same apply summary as `vault`: a failed write is counted under `error`, each failed item is listed with its source path and reason, and the run ends on `N items failed, M written` with a non-zero exit instead of exit 0.
- **Audit log labels.** `invitation.accept_signed_in`, `auth.sso_unlinked` and `auth.sso_bound_elsewhere_refused` now show a plain-words label in the web UI instead of the humanized event name.

### Documentation
- **`docs/migrate-from-vault.md` step 4** states that the `--apply` summary line is authoritative and keeps the report `jq` count as a cross-check only.
