### Testing

- `TestStallMonitorStartDoesNotBuildMetricTable` now bounds the child process's allocation relative to a baseline measured in the same process (the monitor's start work without the runtime/metrics read) instead of an absolute 4 KiB, which failed once in CI at 6,408 bytes.
