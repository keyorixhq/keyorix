### Testing

- Merge-queue flake tails: the DeferredTx lockout-burst test tolerates the in-memory fallback it legitimately uses, the torn-write key-file child no longer writes coverage or test-log files under its 7-byte limit, and handler tests initialise i18n in TestMain so they pass when run alone.
