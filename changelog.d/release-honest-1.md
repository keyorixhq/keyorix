### Security

- Release: the RC gate result can no longer vouch for a run it did not make. `rc-gate.sh` records whether any test hook was set and the SHA-256 of the checksums it verified, and `--check-result` (with the new `--checksums FILE`) refuses a hooked result, a missing or bad checksum line and a result for another checksum file.
- Release: one exact keyless cosign identity form, `https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/<tag>` (and `docker-publish.yml` for images), in `SECURITY.md`, the release checklist and `install.sh`. The regexp form that accepted any tag or branch is gone. `install.sh` gains `--version TAG` and `--require-signature`, which aborts when cosign is missing instead of installing unverified.
- Release: `scripts/release/binary-readback.sh` reads the embedded update and licence trust keys and the Go module set back out of a built binary and compares them with the keys and SBOM that were meant to ship.

### Changed

- Release: the GitHub Release body of every `v0.x` tag starts with the ADR-067 pre-1.0 notice (no support period declared, development tag, no Declaration of Conformity, CE marking or signed update bundle), also for a hand-written notes file; the notice counts against the length limits.

### Documentation

- The schema epoch for `main` in `docs/operator/upgrade-rollback.md` is 12 (v0.97.0 stays 10, and gets its own row), ADR-101 no longer states a stale "now 9", and ADR-073 carries an amendment with the current SBOM counts (14 Go SBOMs, 6 links, 15 files).

### Removed

- `scripts/build-release.sh`, an unreferenced script (no workflow, Makefile target or document called it) that built binaries without the embedded trust keys, SBOMs or signatures into `dist/<version>/`, a second release path beside `make release`.

### Testing

- `scripts/release/check-release-numbers.sh` (with `--self-test`) fails when the epoch or SBOM counts quoted in the release docs differ from `currentSchemaEpoch` and the Makefile recipes. New self-tests: `rc-gate-selftest.sh`, `install-sh-selftest.sh`, `binary-readback.sh selftest`, and the pre-1.0 cases of `release-notes-selftest.sh`.
