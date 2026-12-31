### Security
- **A trusted signing key's last valid day is judged at the licence time floor, not on the host clock alone.** A clock set back no longer revives a licence-signing or update-signing key that ran out before the build date of the binary (server, `keyorix bundle verify`) or, for `keyorix bundle import`, before the release date of the last verified import in `--dest`. A key in date at the floor stays trusted; a refusal names the floor.

### Changed
- **`keyorix license install` and `license status` take `--server-config <file>`**, like `bundle import`: they judge with the server's `license.grace_hours` through the same conversion. All three commands also take `license.deployment_id` from that file when `--deployment-id` is not given. An unreadable named file, `--grace-hours` together with `--server-config`, or a `--deployment-id` that differs from the file's is an error.
