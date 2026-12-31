## Licence: signing-key expiry at the time floor

- **A signing key's last valid day is judged at the time floor.** Before: a key embedded with
  a last valid day (`keyID=base64@YYYY-MM-DD`) was judged on the host clock alone, so a clock
  set back to before that day made the key trusted again. Now the server, `keyorix bundle
  verify` and `keyorix bundle import` judge it at the later of the host clock and the floor the
  licence is judged at (the build date of the binary; for `bundle import`, raised to the release
  date of the last verified import in `--dest`). A key that ran out before that date is refused
  with `... (judged at the time floor ...: this host's clock reads earlier, it may have been set
  back)`. A key in date at the floor is not affected. Action: correct the host clock.
