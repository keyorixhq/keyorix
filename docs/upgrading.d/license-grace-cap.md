## Licence grace capped at 90 days; clock before issue date degrades

- `license.grace_hours` applies at most `2160` (90 days). A larger value does not stop the server:
  it starts with `2160` and logs `WARNING: license.grace_hours is <n>; the maximum is 2160 (90 days):
  using 2160`. Lower it, or remove it to use the default `336` (14 days), to clear the warning.
  `keyorix license status --grace-hours` and `license install --grace-hours` apply at most 90 days
  as well.
- A host clock more than 24 hours before a licence's `issued_at` makes the licence `invalid`:
  commercial features are off until the clock is corrected; secrets access and the server are not
  affected. `keyorix license status` shows the reason with both dates. `keyorix license install`
  refuses the licence until the clock is right.
- A licence that grants features and carries no `deployment_id` keeps working, and its status note
  now says that it grants on any install that trusts its signing key. Ask for a licence bound to
  your `license.deployment_id`.
