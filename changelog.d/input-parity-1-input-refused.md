### Fixed

- **A schedule or tags request missing a required member is refused.** `PUT
  /api/v1/secrets/{id}/schedule` answers 400 for an absent or `null` `allowed_days`,
  `start_hour` or `end_hour` (a missing `start_hour` used to open the access window at
  midnight), and `PUT /api/v1/secrets/{id}/tags` answers 400 for an absent or `null`
  `tags` (it used to wipe the secret's tags). An explicit `start_hour: 0` and an
  explicit `tags: []` stay valid (#5791).
