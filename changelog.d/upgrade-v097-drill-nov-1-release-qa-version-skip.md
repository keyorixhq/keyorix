### Internal
- **The version-skip upgrade scenario runs against v0.96+/v0.97 binaries again.** `scripts/release-qa/scenario_version_skip_postgres.sh` started its OLD server from `admin init`'s config, which has had TLS, `security.require_transport_tls` and `security.require_mfa` on since v0.96.0, so the server never became healthy; it also broke with relative binary paths. The scenario now switches those three off for its plain-HTTP OLD phase and makes the paths absolute (selftest cases in `scripts/drills/selftest.sh`). `scripts/drills/lib.sh` `pg_empty_schema` no longer prints one `NOTICE: drop cascades` line per table into the drill output.

### Documentation
- **`verifying-releases.md` no longer says `verify-release.sh --assets-dir` with `--skip-binaries` FAILs (#4269).** That was fixed in the script (its self-test 17 pins it); the run ends INCOMPLETE (exit 2), not FAILED, when the binaries are absent. Seen on the published v0.97.0 assets.
