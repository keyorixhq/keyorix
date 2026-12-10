### Fixed

- Registering a passkey, activating or disabling MFA, regenerating recovery codes and removing the last passkey now answer a retryable `503` (`storage_unavailable`, with `Retry-After`) when the change's transaction reports an error after it asked to commit, so the change may or may not have landed. They answered `400` "an internal error occurred" before, which a client reads as a refused request; the passkey or MFA change had in fact been committed and a retry met a purged session (`401`).
