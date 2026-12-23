### Fixed

- **A schedule or tags request missing a required member is refused.** `PUT
  /api/v1/secrets/{id}/schedule` answers 400 for an absent or `null` `allowed_days`,
  `start_hour` or `end_hour` (a missing `start_hour` used to open the access window at
  midnight), and `PUT /api/v1/secrets/{id}/tags` answers 400 for an absent or `null`
  `tags` (it used to wipe the secret's tags). An explicit `start_hour: 0` and an
  explicit `tags: []` stay valid (#5791).
- **gRPC refuses a NUL character in a string field, as REST does.** An authenticated
  gRPC request with a NUL in any string field (nested, repeated, map key or value, every
  message of a stream) answers `InvalidArgument` naming the field, before the handler;
  on PostgreSQL it used to end in `Internal`. The secret value of `CreateSecret` and
  `UpdateSecret` is exempt, as on REST (#5858).
