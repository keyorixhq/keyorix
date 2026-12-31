## Licence: signing-key expiry at the time floor, `--server-config` for license commands

- **A signing key's last valid day is judged at the time floor.** Before: a key embedded with
  a last valid day (`keyID=base64@YYYY-MM-DD`) was judged on the host clock alone, so a clock
  set back to before that day made the key trusted again. Now the server, `keyorix bundle
  verify` and `keyorix bundle import` judge it at the later of the host clock and the floor the
  licence is judged at (the build date of the binary; for `bundle import`, raised to the release
  date of the last verified import in `--dest`). A key that ran out before that date is refused
  with `... (judged at the time floor ...: this host's clock reads earlier, it may have been set
  back)`. A key in date at the floor is not affected. Action: correct the host clock.
- **`license install` and `license status` take `--server-config`.** Before: only `bundle
  import` read the server's `license.grace_hours`; `license install/status` used
  `--grace-hours` or 14 days. Now all three accept the server's config file and also read
  `license.deployment_id` from it when `--deployment-id` is not given:

  ```
  keyorix license status --server-config /etc/keyorix/keyorix.yaml --license /etc/keyorix/license.jwt
  ```

  New refusals, all usage errors: `--grace-hours` together with `--server-config`, and a
  `--deployment-id` that differs from the file's `license.deployment_id` (this also applies to
  `bundle import`). Action: pass one of the two, or make them agree. Without `--server-config`
  nothing changes.
