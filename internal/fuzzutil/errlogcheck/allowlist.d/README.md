# errlogcheck exceptions

Exceptions to the error-log-as-failure oracle (see docs/fuzzing/stream-oracles.md).

One file per exception, `<name>.tsv`, holding one row of three tab-separated
columns:

    harness <TAB> message substring <TAB> reason

A row silences ERROR-level records of that harness whose message contains the
substring. A row without a reason is refused when the list loads. A reason says
why this path may log at ERROR for a client-error input; "it is noisy" is not
one. Delete the file when the cause is fixed. One file per entry keeps two PRs
that add exceptions from colliding in the merge queue.
