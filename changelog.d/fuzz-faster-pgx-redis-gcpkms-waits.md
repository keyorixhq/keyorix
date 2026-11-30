### Testing

- Fuzz harnesses for pgx, go-redis and the GCP KMS client wait less on idle hostile servers: pgx drain gap 25 ms to 10 ms, go-redis read deadline 100 ms to 30 ms, GCP KMS per-call context 500 ms to 150 ms (retryable gRPC codes no longer burn the whole window). Corpus replay is 2-3x faster with all oracles unchanged.
