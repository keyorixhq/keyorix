## `admin validate` checks the schema; `verify-release --require-signature`

`keyorix-server admin validate` now runs the schema epoch and compatibility-floor check
the server runs at start, read-only. A database the server refuses to start on now makes
`admin validate` exit 1 with the server's message, where it used to print "All validations
passed!" and exit 0. A script that treated that exit code as "safe to start" now sees the
refusal first. When the database cannot be reached the command prints
`Schema epoch and compatibility floor: NOT CHECKED (<reason>)` and keeps exit code 0 (a
first install has no database yet); read that line, it is not a pass. See
[startup refusals](../operator/startup-refusals.md#what-admin-validate-says-about-the-schema-before-you-start-the-server).

`keyorix verify-release` now ends an unsigned run with "Only checksums were verified" and
still exits 0. To make an unsigned release a failure in a script, add `--require-signature`
with `--trusted-root` and `--tag`: the exit code is then 0 only when the signature of
`checksums.txt` was verified, 1 when it is missing or bad, and 2 when `--trusted-root` is not
given. See [verifying releases](../operator/verifying-releases.md#requiring-the-signature).
