## `bundle import` keeps working after the update signing key is rotated

**What changes.** Each `keyorix bundle import` writes `.keyorix-manifest.signed` into `--dest`.
The next import checks that file before it removes the files the earlier import staged. Until now
it checked the file only against the keys this CLI trusts. A CLI built after the update key was
rotated (it no longer trusts the old key-id), or a CLI whose copy of the old key has passed its
validity date, therefore refused every bundle into an existing `--dest`, including bundles signed
by the new key.

Now the import also accepts that file when the install-state record outside `--dest`
(`$XDG_CONFIG_HOME/keyorix/bundle-installs/`, `~/.keyorix/bundle-installs/` or
`KEYORIX_BUNDLE_STATE_DIR`) recorded its SHA-256 and key-id when it was imported. The output then
shows `previous import: signed by key-id <old>, which this binary no longer trusts (...); accepted
because the install-state record pinned it when <version> was imported on <date>`. Every NEW bundle
is still checked against the keys this CLI trusts: a bundle signed by a retired or expired key is
refused as before.

**What you may see.** The install-state record gets these fields at the first import with this
release. A `--dest` whose last import was made by an older CLI has a record without them. If the
update key is rotated before that `--dest` has had one import with this release, the next import
is refused. The message names the key-id, the version and release date of the previous import, and
the way out: move `--dest` aside and import into a new, empty `--dest`. If the new `--dest` has the
same path, add `--reset-install-state` and `--installed-version <running version>`. Nothing is
staged when the import is refused. The same refusal appears when `KEYORIX_BUNDLE_STATE_DIR=-`
turns the install-state record off, and when the file in `--dest` is not the one that was recorded.

**What to do.** Before you retire an update key, import one bundle with this release into each
`--dest`. After that, imports keep working once the old key is gone.
