- **INV-KSYNC-pass-bounded-by-pass-timeout** The fetch phase of a reconcile pass is bounded
  by `pass_timeout` (`WithPassTimeout`, default `DefaultPassTimeout` 10 min; config
  validation and the option both refuse a non-positive value, so the bound cannot be
  switched off). A fetch the deadline ended is classified `ErrTimeout`: its target counts
  as failed and `KeyorixUnreachable`, keeps its current Secret, and is never "upstream
  gone", so a timed-out fetch can neither prune nor trip the mass-prune count. The deadline
  covers ONLY the fetch phase: the targets fetched before it are still applied and pruned
  with the parent ctx (a shutdown still ends the pass at once), so a pass that keeps
  hitting the deadline does not stop every other target from syncing. Why: a server
  answering HTTP 429 with a long Retry-After kept a pass open for minutes (#5567
  follow-up); the first version of the bound gave the whole pass one deadline, so a
  deadline during phase 1 failed every phase-2 sink call and no target ever synced.
  Guard: `TestSync_PassDeadlineStillAppliesFetchedTargets` (`internal/k8ssync`; a sink that
  honours ctx like `RESTSink`, nine fetched targets applied and the blocked tenth held;
  red at the previous head), `TestSync_PassDeadlineBoundsRateLimitedPass`,
  `TestNewEngine_DefaultPassTimeout`, `TestLoadConfig_PassTimeout`.
  NOT covered: the apply/prune phase has no deadline of its own beyond the per-call 30 s
  `RESTSink` client timeout.
