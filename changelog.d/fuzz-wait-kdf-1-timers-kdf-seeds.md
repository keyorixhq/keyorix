### Testing

- `FuzzCanaryLeakUnderFault` is seeded with one input per operation and fault kind (132 seeds instead of 3,168, 1,700 of which only skipped), so a short run reaches mutation. The full operation x call x kind sweep runs as the plain test `TestCanaryLeakEveryCallEveryKind`.
