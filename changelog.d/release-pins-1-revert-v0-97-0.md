### Documentation
- **The install docs pin the newest published release again.** The Compose image tags, the `git clone --branch` lines and the `V=` variables in `README.md`, `QUICK_START.md`, `INSTALL-WITH-AI.md`, `docs/SELF_HOSTING.md`, `docs/operations/quickstart-60s.md` and `docker-compose.yml` named v0.98.0 before that tag existed, so a copy-pasted quick start failed. They are back at v0.97.0 and move forward with `scripts/release/bump-pins.sh` when the release is tagged. The `CHANGELOG.md` heading of the unreleased section is `## Unreleased` again until then.

### Testing
- `scripts/release/check-docs-version.sh v0.97.0` reports 8 mismatching pins on the old docs and none after this change; `TestComposeImagePinsMatchLatestRelease` (`deploy/compose_pins_test.go`) keeps the Compose pins in step with the newest `## vX.Y.Z` heading of `CHANGELOG.md`.
