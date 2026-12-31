Fixtures for `scripts/ci/queue-tip.sh --self-test` (`TestQueueTipSelfTest`).

- `queue-two.json`: a GraphQL `mergeQueue(branch:"main")` response with the two
  PRs that were in the queue on 2026-12-31 (#6383 then #6394, head SHAs as
  GitHub reported them). The session sandbox cannot POST GraphQL, so the
  envelope is the documented response shape of the query in the script; the
  workflow logs the raw response on every run (`queue response: ...`).
- `queue-empty.json`, `queue-null.json`, `queue-errors.json`,
  `queue-badsha.json`: an empty queue (valid) and three responses the script
  must refuse rather than read as an empty queue.
- `*_test.go.txt`: test files for the static-guard name rule; the self-test
  copies them to a temp dir as `_test.go` (kept as `.txt` so no Go tool or
  repo guard treats them as tests).
