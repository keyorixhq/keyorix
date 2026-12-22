### Fixed

- A database fault no longer answers like a permission refusal. When the project's
  MFA policy cannot be read, project-scoped REST routes answer 503
  `storage_unavailable` (with `Retry-After`) instead of 403 `ProjectMFARequired`, and
  gRPC answers `Unavailable` instead of `PermissionDenied` (#5787). When a per-secret
  ACL row cannot be read, the secret routes answer 503 "authorization temporarily
  unavailable, please retry" / `Unavailable` instead of 403 / `PermissionDenied`
  (#5788). A storage fault on `PUT /api/v1/secrets/{id}/schedule` answers 500
  `InternalError` instead of 400 (#5789). The request is still refused in every case;
  a real refusal (no permission, a project that requires MFA, an invalid schedule)
  answers exactly as before. The new answers carry fixed text only, no driver error,
  DSN or SQL.
