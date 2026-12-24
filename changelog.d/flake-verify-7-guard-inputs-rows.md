### Fixed

- **Three guards that only the merge queue ran now also run on a pull request that changes their inputs.** `TestMatrixIsCurrent` (handler, gRPC, core and route-inventory changes), `TestDepFuzzGaps_*` (any `go.mod` or Go import change) and the registration mutants (any change) had no guard-inputs row that matched, or a row with too narrow globs, so a stale matrix or a missing fuzz exemption reached the queue and failed every entry behind it. The depmatrix baseline line that the new row retires is removed.
