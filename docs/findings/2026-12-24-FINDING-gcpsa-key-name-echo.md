# FINDING: GCP service-account rotation echoes a key name taken from the IAM reply into its error text

**Date:** 2026-12-24
**Component:** `internal/rotation` (`gcpsa.go` — `nameUnreadableGCPKey`, `rollbackNewKey`, `GenerateUpstreamCommit`)
**Status:** Fixed (branch `fzi-451/gcpsa-key-name-echo`)
**Regression test:** `TestGCPSAErrorsNeverEchoReplyKeyNames` (`internal/rotation`)
**KFZ id:** KFZ-2026-291
**Severity:** Low (hardening; reachable only from a hostile IAM endpoint or a TLS-terminating proxy)

## Summary

When the create reply of a GCP service-account key rotation is unreadable (no key material, or
key data that does not decode), the executor names the key it may have created so an operator can
remove it. The name was copied from the reply. A hostile endpoint could therefore put arbitrary
text into the error returned to the caller: the hostile-endpoint fuzzer's canary appeared in the
text through a create reply whose `name` was the canary and which carried no key data. The same
copy was made for key names taken from the second listing, from the rollback failure text and
from the partial-rotation error. Production dials Google's fixed endpoint over TLS, so the reach
is a hostile endpoint or proxy only; no secret or key material was exposed.

## Reproduction

`FuzzGCPServiceAccountRotateHostileIAM` (oracle O7 LEAK) failed 3 of 3 on `main` with a two-step
program: a normal list, then a 200 create reply `{"name":"<canary>"}`. The deterministic test
`TestGCPSAErrorsNeverEchoReplyKeyNames` covers the five echo sites with several hostile name
shapes; it fails on the previous code and passes now.

## Fix

`gcpKeyNameForError` rebuilds the name shown in an error from our own service-account name and
the key id (the part after `keys/`, letters and digits only, at most 64 characters). A name
without such an id is replaced by a fixed placeholder. The functions that return the names to
callers (`PartialRotationError.Leftover`) are unchanged, so audit rows still carry the exact
names the delete was attempted on.

The name also reached the error text a second way: over the real IAM client a failed DELETE
(connection reset, EOF, timeout) returns a `*url.Error` whose text holds the request URL, which
is built from the reply's key name. The IAM client adapter now replaces that URL with a fixed
placeholder (`redactGCPURLErr`) on every call, keeping the wrapped cause so timeout and
cancellation checks still work. `TestGCPSAErrorsNeverEchoReplyKeyNames_RealClientTransport`
covers the prior-delete, rollback and eviction paths against a fake endpoint that drops the
DELETE connection.

## Severity

Low. The only party who controls the text is the IAM endpoint, which the executor already
trusts with the key material; the exposure is the error text and whatever logs it.
