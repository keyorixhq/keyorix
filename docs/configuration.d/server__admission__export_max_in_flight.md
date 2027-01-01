### `server.admission.export_max_in_flight`

`server.admission.export_max_in_flight` (int, default `max_in_flight / 16`, at least 2 and never
above `max_in_flight`) caps how many export requests (audit export, CSV inventories and reports) run
at once. An export also takes one of the `server.admission.max_in_flight` slots, so long exports can
never take every slot.

```yaml
server:
  admission:
    export_max_in_flight: 4
```

Unset or `0` uses the default. The server refuses to start with a negative value or one above
`server.admission.max_in_flight`.
