### Testing

- SAST-EMIT-1: `tools/sastemit` turns the sinkinv sink inventory into a ranked list of uncovered sink tuples and writes DRAFT fuzz harnesses for them into a directory that is not compiled by default. Nothing is wired into `targets.conf` automatically. Five of the tuples were refined by hand into fuzz targets with a planted-defect entry each (FuzzKEKIDMatchesDifferential, FuzzRequireCSRFDecision, FuzzMetricsHandlerToken, FuzzHandlerWithTokenGate, FuzzEnsureRawColumnShape). Test tooling only; no product change. Doc: `docs/fuzzing/sast-emit.md`.
