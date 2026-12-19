### Testing

- Add a virtual-time oracle (`internal/fuzzutil/timeoracle`) that checks time-bound decisions (session, token and lease expiry, limiter windows, federated-token not-before/expiry, retry waits, issued-credential expiry) at one tick before, at and after each edge and across seeded advance/clock-step schedules, with an inventory in `docs/fuzzing/time-oracle.md`.
