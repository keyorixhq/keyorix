### Testing

- `TestStallMonitorStartDoesNotBuildMetricTable` now runs three independent fresh child processes and checks the smallest allocation against the unchanged 4 KiB limit, so one noisy child (6,408 bytes seen once in CI) cannot fail it while the defect (about 9.5 KiB in every child) cannot hide.
