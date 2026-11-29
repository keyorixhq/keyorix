### Testing

- `FuzzPanicDumpCanary` builds its fault world (schema migration, router, gRPC server) once per worker process and resets it in place for every input, as `FuzzPanicDumpCanaryPG` and `FuzzOwedAuditRevocations` already do, instead of rebuilding it per input. About 3.4x more executions in a 40 s run on the same hardware (531 to 1,789, baseline replay included). The oracle, the operations and the canaries are unchanged; `TestPanicDumpCanary_ReuseMatchesFreshWorlds` checks that every seed input gives the same verdict on a reused world as on a fresh one.
