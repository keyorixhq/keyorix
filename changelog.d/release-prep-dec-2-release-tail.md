### Documentation
- **Release tail for the next tag.** `docs/VERSIONING.md` lists the seven ignored config keys (`secrets.chunking`, `secrets.limits.max_secrets_per_user`, `server.http.keepalive`, `client.endpoint`, `client.timeout`, `client.auth.type`, `audit.checkpoint_notary.type`) with their earliest removal version, and tests fail when a deprecated key in the code or in `docs/upgrading.d/` has no row. `RELEASING.md` says what to do when Trivy flags a base-image package, and the release checklist names every install-doc version pin.

### Testing
- **Two guards no longer fail on the release PR.** `TestFastKDFTagIsConfinedToFuzzTooling` allows the tag name in `CHANGELOG.md`, and `TestGuardInputsMapIsLive` is evaluated on the tree with the changelog fragments assembled away (found by a native `make release` rehearsal). The stale `AlertNewAnomalies` audit-discard exemption is removed.
