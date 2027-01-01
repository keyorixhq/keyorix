### `server.admission.max_in_flight`

`server.admission.max_in_flight` (int, no default) is how many admitted API requests one replica
runs at once when `server.admission.enabled` is true. Operations that narrow access and break-glass
are not counted against it.

```yaml
server:
  admission:
    enabled: true
    max_in_flight: 64
```

It is required when the limit is enabled: the server refuses to start with it unset, zero or
negative. Pick it from your database's connection pool and measured latency rather than CPU count;
a value too low refuses work the server could have done, too high lets the queue grow inside the
database instead of in front of it.
