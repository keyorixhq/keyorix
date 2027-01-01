### `server.admission.retry_after_seconds`

`server.admission.retry_after_seconds` (int, default `2`) is the value of the `Retry-After` header
(REST) and the `retry-after` trailer (gRPC) on a request refused by the admission limit.

```yaml
server:
  admission:
    retry_after_seconds: 2
```

Unset or `0` uses the default. The server refuses to start with a negative value.
