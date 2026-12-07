### Documentation

- The release checklist now says that the native upgrade drill's SQLite rollback leg (`upgrade.sqlite` in `scripts/release/rc-gate.sh`) fails when the previous release is v0.97.0 or newer, because the v0.97.0 binary refuses the in-place restore the drill uses (#5237). The PostgreSQL leg and both backup-restore legs pass.
