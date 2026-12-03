# FINDING: Rotation simulate returned the raw storage error to the caller

**Date:** 2026-12-02
**Component:** `internal/core` (`rotation_dryrun.go` — `checkPolicyExists`)
**Status:** Fixed (PR #5041, branch `fuzz/oh-faultops1`)
**Regression test:** `TestCheckPolicyExists_StorageErrorFirstQuery` (`internal/core`)
**Severity:** Low

## Summary

`POST /api/v1/secrets/{id}/rotation/simulate` built the `policy_exists` check message with
`fmt.Sprintf("could not list rotation policies: %v", err)` for both of its
`ListRotationPolicies` queries, and the handler returns that message in the response body.
A database driver error can quote the failing row or key, so the caller saw internal text.
Every other route in the canary sweep keeps the storage error out of the response.

## Reproduction

Found by `FuzzCanaryLeakUnderFault` / `TestCanaryLeakAcrossSecretOperations`
(`server/faultops`) once the injected storage error carried row data (`faultRowDataToken`):
the `REST POST /api/v1/secrets/{id}/rotation/simulate` subtest with
`ListRotationPolicies#1/error` reports a CANARY-LEAK VIOLATION on the http response.

## Fix

Both queries return the fixed message `could not list rotation policies` and log the error
to the operator log. `TestCheckPolicyExists_StorageErrorFirstQuery` and
`TestCheckPolicyExists_StorageErrorSecondQuery` assert the error text is absent from the
message; the canary sweep runs the route with no tolerance.

## Severity

The caller needs `rotation:simulate` on the secret, and the echoed text is a driver error
about a rotation policy query, not secret material.
