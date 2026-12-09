### Testing

- The IO-fault fuzzer no longer reports a Postgres sequence gap as a partial commit: the `login_attempts` row of a password-reset budget write that was retried after a lost COMMIT is the reference run's row under the next serial ID, so `LoginAttempt.ID` is presence-only in the state snapshot. A password-reset lost-COMMIT seed now runs on both backends.
