### `server.admission.max_waiting`

`server.admission.max_waiting` (int, default `server.admission.max_in_flight`) is how many requests
may wait for a slot at once. A request that arrives when that many are already waiting is refused
immediately, without waiting (`keyorix_admission_refused_total{reason="queue_full"}`).

```yaml
server:
  admission:
    max_waiting: 64
```

Unset or `0` uses the default. The server refuses to start with a negative value.
