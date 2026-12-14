### Testing

- Merge-queue flake tails: the DeferredTx lockout-burst test no longer asserts an empty in-memory fallback (a stale deferred snapshot can divert a failure there even with the shard mutex held), and a new deterministic test proves that recordFailedLogin is serialised by the user's loginFailureLock shard. The torn-write key-file child prints its verdict to stdout and no longer runs with -test.v. Handler tests initialise i18n in TestMain so they pass when run alone.
