# Air-gapped update bundles: what `bundle import` refuses and why

**Not usable with v0.97.0 or earlier.** Those releases embed no update-signing key and have no official bundle, so `bundle verify` and `bundle import` refuse every bundle on v0.97.0 (see [embedded-keys-caveat.md](../security/embedded-keys-caveat.md), EMBEDDED-KEY-CAVEAT). This page describes the mechanism as built and tested on `main`.

An air-gapped site gets Keyorix releases as one signed file, `keyorix-<version>.tar.gz`. You
check it with `keyorix bundle verify` and stage it with `keyorix bundle import --dest <dir>
--server-variant standard|airgap`, then load the images and run the Helm upgrade from that
directory. This page covers the three rules import enforces on top of the signature check. For
each one it says what is refused, which flag (if any) overrides it, and what you see in the
output. Import also refuses a bundle that carries the other server variant than the one
`--server-variant` names; no flag overrides that. The file format and the signature rules are
in [signed-formats.md](../security/signed-formats.md).

## 1. A bundle older than your CLI is refused

**What is refused.** Import refuses a bundle whose version is lower than the version of the
`keyorix` binary you are running. If your CLI is 0.98.0, a validly signed v0.97.0 or
v0.98.0-rc.1 bundle is refused. A bundle of the same version or newer is accepted.

**Why.** A signature proves Keyorix built the bundle. It does not prove the bundle is current.
Someone who kept an old signed bundle, perhaps one with a known vulnerability, could hand it to
you as "the update". The install-state checks (`--installed-version`, the recorded install under
`--dest`) catch this only while that state exists. This check does not depend on that state, so
none of these turns it off:

- `--force`
- `--reset-install-state`
- `KEYORIX_BUNDLE_STATE_DIR=-`
- a new or emptied `--dest`

**Override.** `--allow-older-bundle` is the only override. Use it only when you really mean to
go back to an older release. The output records that you used it, with a stdout line such as
`replay floor: OVERRIDDEN by --allow-older-bundle (bundle v0.97.0 is older than this CLI 0.98.0)`
and a `WARNING:` line on stderr. Keep the output with your change record.

**Rolling back.** `--allow-older-bundle` does not get an older bundle into a `--dest` that
already holds a newer import: the no-downgrade check still refuses that. Import the older bundle
into a new, empty `--dest` with `--allow-older-bundle`. If you reuse the path of a directory you
removed, also pass `--reset-install-state`.

`keyorix bundle verify` never refuses on this rule. It warns that import will refuse the bundle.
A development build of the CLI carries no release version. It says so on stderr and does not
apply this rule.

## 2. Files the previous release shipped and this one does not are removed

**What happens.** When you import over an earlier import in the same `--dest`, import deletes
the files the earlier bundle installed that the new bundle no longer contains. It lists every
file it removed. Without this step an upgrade from 0.97 to 0.98 would leave both
`charts/keyorix-0.97.0.tgz` and `charts/keyorix-0.98.0.tgz` in place, and
`helm upgrade keyorix <dest>/charts/keyorix-*.tgz` could pick the wrong one.

**What is never touched:**

- anything outside `--dest`
- any file the earlier bundle did not install, such as your own notes in the same directory
- a path that is now a directory or a symlink, or sits under a directory that was replaced by
  a symlink or a file
- a path that is the same file as one the new bundle installs, as `README.md` and `readme.md`
  are on a case-insensitive filesystem

Import leaves such a path in place and prints a `WARNING:` naming it and the reason. Directories
that end up empty after the removal are left in place.

If a step fails after import has started changing `--dest` (moving the verified files into
place, removing stale files, or writing the install records), import says `import incomplete`.
Fix the cause and run the same command again to finish. If the message asks for
`--reset-install-state` (the install-state record outside `--dest` could not be updated),
add that flag to the re-run.

**What is refused.** Each import writes `.keyorix-manifest.signed` next to the staged files. It
records the signed list of what that import installed. If an earlier import is recorded in
`--dest` but this file is missing, damaged, not signed by a trusted key, or names a different
version, import stops before changing anything. It cannot tell which files are safe to delete.
You may see this when importing over a directory staged by a CLI older than this change. In
that case, move the old directory aside and import into an empty `--dest`. If the new `--dest`
has the same path as the old one, pass `--reset-install-state` and `--installed-version
<running version>`; for a new path, `--installed-version` alone. There is no flag to skip this
check.

## 3. Anything in the bundle that is not a listed regular file is refused

**What is refused.** Every entry in the bundle archive must be a regular file listed in the
signed manifest. Verify and import both refuse the whole bundle if it contains any of these:

- a symlink or hardlink
- a device file or a FIFO
- a directory entry
- a global header

The error says `archive entry is not a regular file listed in the manifest` and names the
entry. Nothing is staged.

**Override.** None. Official bundles never contain such entries. If one does, the file was
not produced by the Keyorix release pipeline, or it was altered. Do not import it.

## Licence clock floor

`bundle import` checks the licence before the bundle. It judges the licence by this host's
clock, but never earlier than the latest of:

- the build date of the CLI,
- the signed release date of the last import recorded in `--dest`, when that record still
  verifies,
- the latest release date imported into `--dest`, kept in the install-state record outside it
  (`$XDG_CONFIG_HOME/keyorix/bundle-installs`, `~/.keyorix/bundle-installs`, or
  `$KEYORIX_BUNDLE_STATE_DIR/bundle-installs`).

A clock set back below that date is judged at it, and a `WARNING` names which one applied. The
third item means that someone who can write `--dest`, but not the install-state directory,
cannot lower the floor by putting the signed record of an older import back into `--dest`. That
swap also makes the next import fail, because the record no longer names the installed version.

That date only rises. `--reset-install-state`, `--allow-older-bundle` and a wiped `--dest` at the
same path do not lower it. Only deleting or editing the install-state record does, so keep that
directory writable by the operator account alone. With
`KEYORIX_BUNDLE_STATE_DIR=-` there is no install-state record, and the floor is the build date and
the record in `--dest` only.

**Upgrading the CLI.** An install-state record written by an older CLI has no release date. It
is still read and refuses nothing new; the first import with this CLI adds the date.

## Release age warning

Verify and import both print the bundle's signed release date and its age, for example
`released: 2026-12-02T00:00:00Z (10 days ago)`. If the bundle is more than 180 days old, a
`WARNING:` line on stderr says so. The limit is the `ReleaseAgeWarnAfter` constant in
`pkg/bundleverify/import.go`.

This is only a warning: an air-gapped site may run an old release on purpose. It is there
because a site whose newest bundle is that old has often stopped receiving updates without
noticing, for example a frozen mirror or a transfer job that quietly broke. If you see the
warning, check that your update channel still delivers new releases.

A date in the future usually means this host's clock is wrong. A bundle without a release date
also gets a warning.

## See also

- [Verifying releases](verifying-releases.md)
- [Upgrade drill](drill-upgrade.md)
- `keyorix bundle import --help`
