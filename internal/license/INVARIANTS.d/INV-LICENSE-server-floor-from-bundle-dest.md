- **INV-LICENSE-server-floor-from-bundle-dest** The server's licence gate and its key registry
  are never judged below the build date of the binary, nor, when `license.bundle_dest` is set,
  below the signed `released_at` of the last import recorded in that directory whose signature
  verifies against the registry (already floored at the build date, so an update key expired by
  then verifies nothing); the WARNING names which floor applied. A directory that is missing or
  unreadable, or holds no record or one that does not verify (including a FIFO or other
  non-regular file, or a file over 4 MiB, in the record's place: the read never blocks or buffers
  it), leaves the build date and logs a WARNING naming the directory; an older release date never lowers the floor; the server still
  starts. Why: SECREVIEW-TAILS-JAN01-1 (LICENSE-HARDEN-1 leftover). Guard:
  `server/wire_license_bundle_floor_test.go:TestWireLicense_BundleDestReleaseDateIsFloor`,
  `TestWireLicense_BundleDestUnverifiedKeepsBuildFloor`. Does NOT protect against an actor who can
  write the directory and swaps in an older verified record (the floor then falls back toward the
  build date, never below it), or a server that was not restarted since the last import.
