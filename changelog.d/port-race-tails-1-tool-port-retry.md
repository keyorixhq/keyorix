### Fixed

- Tests and tools: the sdkdiff end-to-end server boot (`scripts/e2e/sdkdiff`) and the config-space fuzz runner (`scripts/fuzzing/configspace`) no longer fail a leg or a case when another process takes the port they picked before the server binds it. They boot again on a new port, at most 3 attempts, and only when the server exited by itself and its own log says the address was in use. The `rc-gate` self-test waits until its busy-port stand-in answers instead of sleeping 1 s, so a slow start on a loaded machine no longer makes the "port already answers" case fail.
