### Internal

- **Release PR pin bump is a script.** `scripts/release/bump-pins.sh vX.Y.Z` rewrites exactly the install-doc pins `scripts/release/check-docs-version.sh` checks (README, QUICK_START, INSTALL-WITH-AI, `docs/SELF_HOSTING.md`, `docs/operations/quickstart-60s.md`, the compose files), refuses a tag that is not `vMAJOR.MINOR.PATCH`, is idempotent, runs on macOS without `sed -i ''` and runs the checker afterwards. `scripts/release/bump-pins-selftest.sh` proves it on a copy of the real docs.

### Fixed

- **`binary-readback.sh sbom` on the CLI.** The CLI links the repository root from `replace => ../`, so the binary records no real version for it while `cyclonedx-gomod` names it by a git-derived pseudo version; the readback reported that as a difference and failed on a correct release build (found by the v0.98.0 native rehearsal). Locally replaced modules are now compared by path on both sides, and the self-test fixture uses the real pseudo-version shape.

### Documentation

- **Release checklist.** Section 1 names `bump-pins.sh` instead of saying there is no bump script, and section 2 records the native macOS rehearsal of `make release` (tool versions that worked, steps and results).
