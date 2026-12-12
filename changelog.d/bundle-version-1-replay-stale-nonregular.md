### Security
- **`keyorix bundle import` refuses a bundle older than the CLI (replay floor).** A validly signed
  old bundle was accepted after `--reset-install-state`, `KEYORIX_BUNDLE_STATE_DIR=-`, `--force`
  or a new `--dest`. The floor does not depend on install state; only the new
  `--allow-older-bundle` flag overrides it, and the override is printed. Verify and import print
  `released_at` and its age, and warn above 180 days (`bundleverify.ReleaseAgeWarnAfter`).
  Guard: `TestImport_ReplayBelowFloorRefusedOnEveryStateReset` (`pkg/bundleverify`),
  `TestBundleImport_ReplayRefusedThroughEveryResetFlag` (`cli/cmd`).
- **Import removes files the previous release shipped and the new one does not.** It works from
  the previous import's signed manifest record (`.keyorix-manifest.signed`, new). It removes only
  regular files inside `--dest` that the previous manifest listed, and refuses when that record
  cannot be verified. Guard: `TestImport_StaleChartRemoved`.
- **Bundle archive entries that are not listed regular files are refused.** Symlinks, hardlinks,
  devices, FIFOs and directories used to be skipped. Guard: `TestVerify_NonRegularEntriesRefused`.

### Documentation
- New operator page `docs/operator/airgap-bundles.md`: what bundle import refuses, which flag
  overrides it, and what the release-age warning means.
