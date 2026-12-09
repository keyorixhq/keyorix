# Trust key custody: update and license signing keys

Issue [#4889](https://github.com/keyorixhq/keyorix/issues/4889). Mechanism: ADR-062
(`pkg/trust`), used by ADR-064 (update bundles) and ADR-065 (offline licenses).

## Decision (2026-12-01, Andrei Beshkov)

Interim keys until the pre-1.0 revisit below:

- Two key pairs, one per purpose, with separate key-ids and separate files: an **update** key
  (signs bundles) and a **license** key (signs license tokens). Neither can verify the other's
  artifacts: `pkg/trust` keeps a registry per purpose and refuses one public key under two
  purposes, and `make trust-keys-check` refuses a shared key-id or public key.
- The private halves are generated and kept on Andrei's laptop only. They never enter this
  repository, CI secrets, a release runner or any other machine. Bundles and licenses are
  signed there (today with `scripts/airgap-proof/airgapkit`, a proof and test aid).
- Only the public halves are committed, as `update.pub` and `license.pub` in
  `deploy/trust/` ([format](../../deploy/trust/README.md)). Both release build paths embed
  them (the `make release` tarballs and the `ghcr.io/keyorixhq/keyorix-server` container
  image built by `server/Dockerfile`); nothing else is needed at release time.

## The release step

Once, on the custodian's machine, offline:

```sh
keyorix trust keygen --purpose update  --key-id update-2026  --dir <offline-dir>
keyorix trust keygen --purpose license --key-id license-2026 --dir <offline-dir>
```

Each prints `-ldflags "-X github.com/keyorixhq/keyorix/pkg/trust.updateKeysB64=update-2026=<base64>"`
(`licenseKeysB64` for the license key). The part after `KeysB64=` is the line to commit.

Then, for the release: **commit the public halves, tag.**

1. Put the `update-2026=<base64>` line in `update.pub` and the license line in `license.pub`,
   both in `deploy/trust/` (with the header comment from the format above), and in the same
   commit remove the caveat as `docs/security/embedded-keys-caveat.md` describes.
2. Tag `vX.Y.Z`. Two builds run, and both refuse to ship without the keys:
   - `release.yml` runs `make release`, which runs `make trust-keys-check` first (the CLI and
     server tarballs).
   - `docker-publish.yml` builds `server/Dockerfile` with `VERSION=vX.Y.Z`. The Dockerfile reads
     the same two files with the same script (`scripts/release/trust-keys.sh`) and, for a
     `v<digit>...` version, runs the same check before `go build`. Any other version (the
     nightly `main` image) is a dev build that trusts no key.

   The check stops with the file name if either file is missing, empty, malformed or the
   all-zero key, or if the two purposes share a key-id or a key, and otherwise prints each
   embedded key-id and public key into the release log (the Docker build log for the image).

A later release needs no step as long as the files stay committed.

To check a built CLI: `keyorix bundle verify --installed-version <running> <bundle>` on a bundle
signed by the update key prints `Bundle verified` and the signing key-id (`update-2026`).

## Rotation and revocation (interim)

- Add the new key as a second line next to the old one, release, and remove the old line in a
  later release (several lines = several trusted keys).
- Removing a line revokes the key only for binaries built afterwards. Binaries already shipped
  keep trusting every key they embed; `pkg/trust` has no revocation list and no expiry. After a
  compromise follow [incident-response.md section 6](incident-response.md#6-signing-and-trust-key-rotation-issue-4889).

## Revisit before 1.0

1. Private halves on a hardware token or HSM instead of a laptop file.
2. Rotation with a one-release overlap as policy: release N embeds old and new, release N+1
   drops the old key; bundles and licenses signed with the new key only from release N on.
3. Out-of-band fingerprint publication (security page and release notes, signed separately
   from the binaries), and a release check that the embedded keys equal the published
   fingerprints.
