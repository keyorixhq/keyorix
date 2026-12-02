### Testing

- FuzzAzureGenerateUpstreamRef now asserts allowlist refusal, revocation of every prior key, partial-rotation reporting, empty-secret and list-failure handling, and adds out-of-prefix seeds; ten oracle-health plants cover the ref validation, rotation steps and the Graph dialer guard (parity and rebind targets).
