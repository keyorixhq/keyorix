### Testing

- `FuzzGRPCRESTSecretReadAuthzParity` and `FuzzConcurrentOpsLinearizable` replace their world every 50 and 500 inputs (new `rebuiltWorld` test helper), so append-only rows no longer slow every later input. A retired world stops its core and closes its pool (FUZZ-DECAY-1).
