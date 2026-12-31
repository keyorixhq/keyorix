## Licence: time floor, one grace period, live licence-file reload, replica check

Four changes to how the licence is judged (ADR-065 amendment of 2026-12-30, option B). None of
them stops the server or changes the community baseline.

- **A clock earlier than the build date is judged at the build date.** Before: with no clock
  mark in the database (a fresh or restored database, or the `license_clock_high_water` row
  deleted) the host clock alone decided, so a clock set back to when an expired licence was
  valid made it grant again. Now the server and `keyorix bundle import` never judge a licence
  at a time earlier than the build date of the binary. `bundle import` also never judges earlier
  than the release date of the last verified import in `--dest`. A licence that expired before
  that date shows `expired`, and the status reason and the start log carry
  `WARNING: this host's clock (...) is earlier than ...`. A licence still in date at that date
  keeps granting with the same WARNING. Action: correct the host clock (NTP). A licence that
  grants with a warning now prints the reason on its `License:` start line.
- **One grace period.** `keyorix bundle import` used a fixed 14 days and ignored
  `license.grace_hours`. Now `bundle import`, `license install/status --grace-hours` and the
  server use one conversion: default 14 days, at most 2160 hours (90 days). To have `bundle
  import` judge with the server's setting, pass the server's config file:

  ```
  keyorix bundle import --server-config /etc/keyorix/keyorix.yaml --license /etc/keyorix/license.jwt --dest /srv/keyorix-stage --server-variant standard keyorix-<version>.tar.gz
  ```

  A `--server-config` that cannot be read or parsed is an error; without the flag the grace is
  14 days, as before. A `--grace-hours` above 2160 now means 2160.
- **The licence file is re-read every minute.** Before: a renewed licence written to
  `license.path` took effect only after a restart. Now every replica re-reads it every minute
  (background job `license_file`, run times under the scheduler metrics) and logs
  `License file "<path>" changed; the licence in it is now in use` followed by the new
  `License:` line. A file that is missing or unreadable keeps the licence in use and logs one
  WARNING. Changed content that is not a valid signed licence keeps the licence in use for one
  minute; if it is still the same content then, it is used, as a restart would. Action: replace
  the file atomically (write a temporary file, then rename it over `license.path`).
- **Replicas compare their licences.** Each replica records its licence state and a SHA-256
  of its licence in `system_metadata` (key `license_fingerprint`). When a replica sees a
  different value there for two minutes in a row it logs
  `WARNING: License: replicas disagree about the licence ...`. Action: give every replica the
  same licence file and the same `license.deployment_id`.
