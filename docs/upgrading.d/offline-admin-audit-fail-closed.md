## Offline admin commands and the first-admin bootstrap fail when the audit log is unavailable

These commands used to finish their work and then print `note: could not record this action to the audit chain` when the audit row could not be written. They now exit non-zero and leave nothing behind:

- `keyorix-server admin recover-admin`: nothing is reset and no one-time password is printed.
- `keyorix-server admin recovery-key rotate` (interactive and unattended): the previous key stays valid. The new key's sheet or `--recovery-key-file` is removed: destroy any copy of it.
- `keyorix-server admin backup`: the archive is removed. If removal also fails, the error names the file: delete it.
- `keyorix-server admin audit export-checkpoint-key`: no key file is written.

`POST /system/init` (first-admin bootstrap) answers `503 audit_unavailable` with a `Retry-After` header and creates nothing. The bootstrap token stays usable.

What to do: restore the audit log's writability (disk space, database permissions, or the cause named in the error), then run the command again. Scripts that treated the printed note as success now see a failure exit code.
