## `keyorix bundle import` refuses older bundles, removes stale files and refuses non-regular entries

Air-gapped sites only. If you do not use `keyorix bundle import`, nothing changes.

- **Older bundles are refused.** Import refuses a bundle whose version is lower than the CLI's
  own version. `--force`, `--reset-install-state`, `KEYORIX_BUNDLE_STATE_DIR=-` and a new
  `--dest` no longer get it through. Use the new `--allow-older-bundle` flag only for a
  deliberate rollback, into a new, empty `--dest`; the override is printed in the output.
  Before: any validly signed bundle passed once the install state was reset.
- **Stale files are removed.** Importing over an earlier import deletes the files the earlier
  bundle installed that the new one does not ship, such as the previous `charts/keyorix-*.tgz`.
  Files the earlier bundle did not install, and anything outside `--dest`, are not touched.
  Directories left empty are kept.
  Each import now writes `.keyorix-manifest.signed` into `--dest`.
- **Action for an existing `--dest`.** A directory staged by an older CLI has no
  `.keyorix-manifest.signed`, so the first import into it is refused with "the previous
  import's signed manifest record at the destination cannot be verified". Move the old
  directory aside and import into an empty `--dest`, passing `--installed-version
  <running version>`. If the new `--dest` reuses the old path, also pass
  `--reset-install-state`.
- **Non-regular archive entries are refused.** Symlinks, hardlinks, devices, FIFOs and
  directory entries used to be skipped silently. Now verify and import refuse the whole bundle.
  Official bundles contain none.
- Verify and import print the signed release date and its age. A bundle more than 180 days
  old gets a warning.

Details: [docs/operator/airgap-bundles.md](../operator/airgap-bundles.md).
