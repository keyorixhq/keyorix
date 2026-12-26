### Fixed

- **Machine-token lifetime is bounded on both transports.** `expires_in_days` below 0 used to mint a token that never expires, and a huge value overflowed the expiry computation. HTTP and gRPC `IssueMachineToken` now share one core check (`core.MachineTokenExpiresAt`): 0 or omitted still means never expires, a negative value or one above 36500 days is `400` / `InvalidArgument` and mints nothing.
