### `server.admission.max_wait`

`server.admission.max_wait` (duration, default `500ms`) is how long a request over
`server.admission.max_in_flight` waits for a slot before it is refused.

```yaml
server:
  admission:
    max_wait: 500ms
```

The wait counts against the request's 60 s deadline, so the server refuses to start with a value
above `5s`, a zero or negative duration, or one it cannot parse. Unset uses the default.
