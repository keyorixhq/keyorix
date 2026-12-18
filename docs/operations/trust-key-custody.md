# Trust key custody: update and license signing keys

Issue [#4889](https://github.com/keyorixhq/keyorix/issues/4889) (closed: the build wiring is done; as of 2026-12-18 no published release embeds a key, the first release with a key is not tagged yet). Mechanism: ADR-062
(`pkg/trust`), used by ADR-064 (update bundles) and ADR-065 (offline licenses).

## Decision (2026-12-01, Andrei Beshkov)

Interim keys until the pre-1.0 revisit below:

- Two key pairs, one per purpose, with separate key-ids and separate files: an **update** key
  (signs bundles) and a **license** key (signs license tokens). Neither can verify the other's
  artifacts: `pkg/trust` keeps a registry per purpose and refuses one public key under two
  purposes, and `make trust-keys-check` refuses a shared key-id or public key.
- The private halves are generated and kept on Andrei's laptop only. They never enter this
  repository, CI secrets, a release runner or any other machine. Bundles and licenses are
  signed there with `keyorix-sign` (see [Signing](#signing-keyorix-sign) below);
  `scripts/airgap-proof/airgapkit` stays a proof and test aid only.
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

1. Put the `update-2026=<base64>@YYYY-MM-DD` line (the validity end, below) in `update.pub`
   and the license line in `license.pub`, both in `deploy/trust/` (with the header comment from
   the format above), and in the same commit remove the caveat as
   `docs/security/embedded-keys-caveat.md` describes.
2. Tag `vX.Y.Z`. Two builds run, and both refuse to ship without the keys:
   - `release.yml` runs `make release`, which runs `make trust-keys-check` first (the CLI and
     server tarballs).
   - `docker-publish.yml` builds `server/Dockerfile` with `VERSION=vX.Y.Z`. The Dockerfile reads
     the same two files with the same script (`scripts/release/trust-keys.sh`) and, for a
     `v<digit>...` version, runs the same check before `go build`. Any other version (the
     nightly `main` image, `VERSION=main`) is a dev build that embeds no key, even with the
     files committed: it refuses every bundle and license.

   The check stops with the file name if either file is missing, empty, malformed or the
   all-zero key, if a line of it would be dropped (a stray `;`, a typographic quote, a
   byte-order mark; the line is named), if a key is a small-order point or a non-canonical
   encoding (pkg/trust refuses those keys at run time too: under the identity point a fixed
   signature verifies for every message), if a line has no validity end (below) or one that is
   not a date or already past, if a key-id is repeated or looks like another (ASCII case,
   `o`/`0`, `i`/`l`/`1`), if one key appears under two key-ids, or if the two purposes share a
   key-id or a key. Otherwise it prints each embedded key-id, public key
   and validity end into the release log (the Docker build log for the image).

A later release needs no step as long as the files stay committed.

To check a built CLI: `keyorix bundle verify --installed-version <running> <bundle>` on a bundle
signed by the update key prints `Bundle verified` and the signing key-id (`update-2026`).

## Validity end per key

A key line ends in `@YYYY-MM-DD`, the last day (UTC) the key is trusted:

```
update-2026=<base64>@2028-06-30
```

- Every binary built from that line refuses the key from 00:00 UTC on the next day, by its own
  clock, with `trust: trusted key is past its validity end: key-id "update-2026" (update) was
  trusted until the end of 2028-06-30 UTC`. Bundles and licenses signed with that key are
  refused from then on, also ones signed before the date, so the date must leave room for the
  rotation overlap (sign with the successor key from release N on, end the old key after the
  last artifact signed with it has been replaced).
- The release gate refuses a key file line without the suffix, naming the line (decision D1,
  2026-12-18): a key without an end would be trusted by every binary built with it for ever. A
  binary still accepts such a key (dev builds, `TRUST_*_KEYS` on the make command line), and an
  older release built from an undated line keeps trusting it.
- `make trust-keys-check` (and the image's tag build) refuses a suffix that is not a
  zero-padded calendar date, and a date before the day the check runs (UTC): a release must
  not ship a key that every binary already refuses. A date that passes later does not fail an
  older release; it fails the next release build, which is the reminder to rotate.
- It bounds a stolen key's lifetime in every binary built with the date, air-gapped ones
  included. It relies on the host clock: an operator who sets the clock back keeps the key
  trusted (the same limit as license expiry).
- The dates for the first production keys are chosen at the key ceremony; `deploy/trust/`
  holds no key yet.

## Signing: keyorix-sign

`keyorix-sign` (`scripts/release/sign`) is the only tool for signing with a production key. It
embeds `update.pub` and `license.pub` of the commit it is built from, and refuses to sign unless
the key file is the private half of a line of that commit, of the right purpose, and within its
validity end. Before it writes anything it verifies its own output with `pkg/bundleverify` or
`pkg/licenseverify` under the same embedded keys a release trusts. It never takes the key from a
flag value or the environment and never prints it.

The tool must be built from a commit that already holds the key lines, so the first key
ceremony takes two offline sessions: keygen (above), commit the public lines, then sign.

**Build (connected machine, from a clean checkout of the commit to sign with):**

```sh
scripts/release/sign/build.sh ~/keyorix-sign linux amd64   # or darwin arm64
```

It refuses a dirty checkout and key lines that fail the release gate. It prints the commit,
the Go version, the target and the SHA-256: write them on paper. Build a second time into a
new path and compare the SHA-256 (same commit, Go version and target give the same bytes). The
Linux binary is fully static; a macOS binary links only the system libraries every Mac has. The
offline machine needs no Go toolchain.

**Run (offline machine; pending the offline machine, not yet run on it):**

1. Copy the binary over and check `shasum -a 256 keyorix-sign` against the paper.
2. `./keyorix-sign keys` prints the commit and, per key, purpose, key-id, validity end and the
   SHA-256 fingerprint of the public key. Compare them with the paper record of the ceremony.
3. Decrypt the key onto the RAM disk under `umask 077` (`age -d -o <ramdisk>/update.pem ...`).
   The tool refuses a key file open to group or others, a symbolic link and anything but a
   PKCS#8 Ed25519 PEM.
4. Sign:
   - bundle: `./keyorix-sign bundle --key <ramdisk>/update.pem --key-id update-2026
     --src <release-dir> --checksums-sha256 <sha256> --version vX.Y.Z --out <file>.bundle`.
     `<release-dir>` holds the files of the release and its `checksums.txt`; `<sha256>` is the
     SHA-256 of that `checksums.txt`, written down on the connected machine after
     `scripts/release/verify-release.sh` passed. The tool refuses a different `checksums.txt`,
     a file it does not list and a file whose hash differs.
   - license: `./keyorix-sign license --key <ramdisk>/license.pem --key-id license-2026
     --licensee <name> --not-after YYYY-MM-DD [--features ... --deployment-id ...]
     --out <file>.token`. A `--not-after` past the key's validity end is refused: every binary
     refuses the key, and so the license, from the next day. A license with `--features` needs
     `--deployment-id`.
   - RC gate probes, once per key: `./keyorix-sign probe --purpose update|license --key ...
     --key-id <id> --out-dir <dir>` writes `<id>.bundle` or `<id>.token` (a license that
     grants no feature). Keep them with the release candidate for its gate.
5. Delete the decrypted key from the RAM disk, then move the outputs to the connected machine.
   An output exists only after it verified; a refusal leaves nothing behind.

## Shells and awk the gate runs under

`scripts/release/trust-keys.sh` is POSIX sh and awk with `LC_ALL=C`. `make` runs it under
`/bin/sh` (bash in sh mode on macOS, dash on Debian and Ubuntu), the image build under busybox
ash and busybox awk (`golang:*-alpine`). `TestTrustKeysGateSameVerdictUnderEveryShell`
(`scripts/release/trustembed`) runs the case table `pkg/trust/testdata/keyfile-cases.tsv`
under each of sh, dash, bash and ksh that is installed. Busybox is not covered by that test;
to run the same table there:

```sh
docker run --rm -v "$PWD":/src -w /src golang:1.27.5-alpine \
  sh -c 'apk add --no-cache make >/dev/null && go test ./scripts/release/trustembed/ -run "TestKeyFileCases|TestTrustKeysGateSameVerdictUnderEveryShell" -count=1 -v'
```

## Rotation and revocation (interim)

- Add the new key as a second line next to the old one, release, and remove the old line in a
  later release (several lines = several trusted keys).
- Removing a line revokes the key only for binaries built afterwards. Binaries already shipped
  keep trusting every key they embed until its validity end (above), or forever for a line
  without one; `pkg/trust` has no revocation list. After a compromise follow
  [incident-response.md section 6](incident-response.md#6-signing-and-trust-key-rotation-issue-4889).

## Revisit before 1.0

1. Private halves on a hardware token or HSM instead of a laptop file.
2. Rotation with a one-release overlap as policy: release N embeds old and new, release N+1
   drops the old key; bundles and licenses signed with the new key only from release N on.
3. Out-of-band fingerprint publication (security page and release notes, signed separately
   from the binaries), and a release check that the embedded keys equal the published
   fingerprints.
