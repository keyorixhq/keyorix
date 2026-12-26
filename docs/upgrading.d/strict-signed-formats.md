## Update bundles and licence tokens use signed format 1; `bundle import` needs `--server-variant`

**What changes.** The update bundle manifest and the licence payload now carry `"format": 1`,
are decoded strictly, and are signed with a signature set that names the algorithm and key-id
of each signature ([security/signed-formats.md](../security/signed-formats.md)). This release
reads only format 1. No published release embeds an update or licence key yet
([security/embedded-keys-caveat.md](../security/embedded-keys-caveat.md)), so no signed bundle
or token in the field is affected. A bundle or token made by an earlier build (a test key, the
air-gap proof) is refused and must be made again with this release's tools.

**What you must do.**

- Add `--server-variant standard` (or `airgap` for the air-gapped server build) to every
  `keyorix bundle import` command. Without it the command stops with a usage error. A bundle
  that carries the other variant is refused and nothing is staged.
- A `--dest` staged by an earlier build holds `.keyorix-manifest.signed` in the old format, and
  the next import into it is refused (`previous import record`). Import into a new, empty
  `--dest`.
- Licence tokens: an earlier-format token shows `state: invalid` with a `signature:` reason, and
  the server runs the community baseline, as for any invalid licence. Issue a new token. A token
  must now carry `issued_at`. `keyorix license issue` and the `airgapkit` proof tool always set it.
- Bundle builders: `bundleverify.BuildManifest` writes `server_variant: standard`; set
  `ServerVariant` on the manifest for an air-gapped build (`airgapkit bundle-build
  -server-variant airgap`).

**What you see.** `keyorix bundle verify` and `bundle import` print a `server:` line, for example
`server:     keyorix standard`.
