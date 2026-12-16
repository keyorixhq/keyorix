## AWS IAM rotation at the two-key limit

An IAM user can hold at most two access keys. When a user is already at that limit, the `aws-iam`
rotation backend now frees a slot only by deleting an **Inactive** key. Before, it deleted the
oldest key (or, failing that, the first listed) before creating the new one.

If both keys are Active the rotation fails without deleting or creating anything, and the error says
so. Deactivate or delete one access key for that user in AWS IAM (the one no longer in use), then
retry the rotation (on demand, or on the next scheduled run). Users with at most one key, or with an
Inactive key, rotate exactly as before. The `gcp-service-account` and `azure-app` backends are
unchanged.
