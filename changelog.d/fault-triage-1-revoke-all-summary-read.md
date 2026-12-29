### Fixed

- The dynamic-secrets kill switch (REST `POST /api/v1/dynamic-secrets/configs/{id}/revoke-all` and gRPC `DynamicSecretService.RevokeAllLeases`) no longer answers 500 / Internal after it has revoked every lease. A panic while reading the config for the summary audit row escaped once the revokes had committed, so the caller was told the call failed, learned nothing about what was revoked, and no `dynamic_secret.bulk_revoke` row was written. That read is now best-effort, as its error already was: the call reports the real counts and the summary row is written without the project.
