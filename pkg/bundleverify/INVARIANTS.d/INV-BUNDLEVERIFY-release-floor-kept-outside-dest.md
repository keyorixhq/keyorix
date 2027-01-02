- **INV-BUNDLEVERIFY-release-floor-kept-outside-dest** Every committed `Import` writes into the
  external install-state record the later of the imported manifest's signed `released_at` and
  the `release_floor` already recorded there, so the value only rises: an acknowledged reset, an
  `--allow-older-bundle` import or a wiped destination at the same path never lowers it.
  `RecordedReleaseFloor` returns it, and `keyorix bundle import` judges its licence no earlier
  than it (on top of the build date and `VerifiedReleasedAt`), so swapping the manifest record
  of an older, validly signed import into destDir does not lower the licence floor. A record
  written by an older CLI (no `release_floor`) gives no floor and refuses nothing. Why:
  BUNDLE-DEST-ROLLBACK-1. Guard:
  `pkg/bundleverify/release_floor_state_test.go:TestRecordedReleaseFloor_SurvivesSwappedOlderRecord`,
  `TestRecordedReleaseFloor_OnlyRises`, `TestRecordedReleaseFloor_OlderCLIRecord`;
  `cli/cmd/bundle_dest_rollback_test.go:TestBundleImportLicence_SwappedOlderRecordKeepsFloor`.
  Does NOT protect against an actor who can also write the install-state directory, a host with
  `KEYORIX_BUNDLE_STATE_DIR=-`, or the server's `license.bundle_dest` floor (the server keeps no
  record outside that directory). The value is unsigned and only ever raises a floor.
