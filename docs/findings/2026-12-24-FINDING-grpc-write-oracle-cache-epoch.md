# FINDING: gRPC fuzz write oracle counted the secret_nodes cache_epoch trigger as a caller write

**Date:** 2026-12-24
**Component:** `server/grpc` (`protoreflect_fuzz_test.go` — `installColumnScopedUpdateTrigger`, `bestEffortSideEffectTables`)
**Status:** Fixed (PR #6048, branch `kxsan-authz1/secretvalue-write-oracle`)
**Regression test:** `TestGetSecretValue_MaxReadsReadByReadOnlyChangesOnlyReadCount` (`server/grpc`)
**Severity:** Informational (test-oracle defect; no product behaviour changed)

## Summary

`FuzzGRPCProtoreflectInvariants` and `FuzzGRPCProtobufGrammarWireInvariants` reported a
read-only `SecretService/GetSecretValue` call as an unexplained `secret_nodes` write
(`secret_nodes:+1`) in long fuzz runs between 2026-12-21 and 2026-12-24. The
read itself is correct: on a secret with `max_reads` set, a value read by any principal
holding `secrets.read` increments `secret_nodes.read_count` (the burn-after-N-reads
accounting, `internal/core/versions.go:readVersionValue`), which the oracle exempts for
read-only and admin callers. The product trigger `trg_secret_nodes_cache_epoch`
(read-path metadata cache, added 2026-10-11) then raises `cache_epoch` on the same row with
a second UPDATE. The oracle's column-scoped counter treated that column as a caller-set
column and counted the statement. No row is inserted and no other column changes.

## Reproduction

The saved fuzz inputs select `GetSecretValue` on the canary secret, but they replay green
from a fresh world: the failure needs an earlier admin iteration to have set `max_reads` on
the canary. `TestGetSecretValue_MaxReadsReadByReadOnlyChangesOnlyReadCount` builds that state
deterministically (admin `UpdateSecret` with `max_reads`, then a read-only
`GetSecretValue`) and fails with `secret_nodes:+1` when `triggerMaintainedColumns` is empty.

## Fix

`triggerMaintainedColumns` declares `secret_nodes.cache_epoch`; the column-scoped UPDATE
counter leaves it out, so each UPDATE is judged on the columns its own statement changed.
`TestPRWorldColumnScopedExemptionsHoldOnRealSchema` checks every column-scoped exemption
against the real fuzz-world schema with its product triggers. The oracle's earlier tests
used a hand-made table without the trigger, which is how the gap went unnoticed. The test
also proves that a read_count UPDATE that changes a caller-set column, or one made by a
zero-grant principal, is still counted.

## Severity

Informational: the defect was in the fuzz oracle, not in a server path. A zero-grant caller
is refused by `GetSecretValue` and leaves `read_count` unchanged (asserted in the regression
test).
