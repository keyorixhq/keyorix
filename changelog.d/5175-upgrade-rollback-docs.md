### Documentation

- Upgrade rollback (UPGRADING section 7, `docs/operator/upgrade-rollback.md`, SELF_HOSTING section 5): the
  v0.97.0-binary case now comes first. A v0.97.0 binary refuses a database whose servers recorded DEK
  rotation protocol 3, even with `--overwrite-existing --replace-existing-data --allow-rollback`, so a
  rollback from main to v0.97.0 is a restore into a fresh, empty data directory (SQLite) or a new, empty
  database (PostgreSQL), checked with `admin verify-audit`. The section also says that PostgreSQL has no audit
  high-water witness, so `--allow-rollback` is not asked for there, and that on SQLite the witness advances
  only when a signed checkpoint is certified, so the refusal may be absent right after an upgrade (#5167).
