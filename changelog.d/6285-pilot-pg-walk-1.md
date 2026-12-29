### Documentation

- PostgreSQL pilot proof: re-walk on `main` (section 7) with three corrections: the recovery key needs a terminal or `--recovery-key-file` (1.7), a share needs project roles for owner and recipient (1.12), and a machine token does not survive `admin restore` (2.12). SELF_HOSTING.md section 5 now says what a restore ends and that `--keep-credentials` keeps it.

### Fixed

- `scripts/migrate/sqlite-to-pg-check.sh`: the kill -9 leg no longer fails after a correct `admin restore --recover` because the key directory's `dek.lock` is present.
- `scripts/drills/kek-archive.sh`: a refused restore is expected to add exactly one `admin.restore_refused` audit event, not to leave the chain unchanged.
- `scripts/drills/key-rotation.sh`: step E reads the recorded `dek.rotation_protocol` instead of pinning 2.
