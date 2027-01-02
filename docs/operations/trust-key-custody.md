# Trust key custody: update and license signing keys

Issue [#4889](https://github.com/keyorixhq/keyorix/issues/4889) (closed: the build wiring is done; checked 2026-12-18: v0.97.0 and earlier embed no key; the first release that embeds one is the first to which the caveat in [embedded-keys-caveat.md](../security/embedded-keys-caveat.md) no longer applies). Mechanism: ADR-062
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
keyorix trust keygen --purpose update  --key-id update-2026  --valid-until <YYYY-MM-DD> --dir <offline-dir>
keyorix trust keygen --purpose license --key-id license-2026 --valid-until <YYYY-MM-DD> --dir <offline-dir>
```

Each prints the purpose, the key's [fingerprint](#key-fingerprint) in full and in paper form,
and the line to commit, `update-2026=<base64>@<YYYY-MM-DD>` (the license key likewise).
`--valid-until` is required. keygen never replaces an existing pair silently: `--force` needs
`--replaces` with the public key line of the pair being replaced.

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
- **Choosing the dates (decision D1 (a), 2026-12-25, [ADR-062](../adr-062-air-gap-updates.md#key-validity-end-and-what-it-signed)).**
  The hard cut-off above stays. The dates for the first production keys are chosen at the
  key ceremony from the support period of the release lines that will embed them
  ([ADR-067](../adr-067-release-lifecycle-support-policy.md)): a key's validity end must lie
  after the end of the support period of every line built with it, plus the successor
  margin of rule 3 below. `2028-06-30` in the example above is an example, not a default.
  Three machine-checked rules go with it. Rule 1 is built; rules 2 and 3 are not (until they
  are, the custodian checks them by hand at release):
  1. **Built.** The issuing tool refuses a licence whose `not_after` is later than its signing
     key's validity end, so no licence outlives its key. `airgapkit license-issue` reads the
     key's own line (`--key-file`, by default the licence key file in `deploy/trust/` (the file
     is created with the first key), or `--key-line`), matched by `--key-id`, and calls `licenseverify.IssueChecked`, which applies
     `licenseverify.CheckIssuePolicyForKey`. `--key-valid-until YYYY-MM-DD` only confirms the
     line: a different date is refused. An absent or unreadable file, a key-id that is not in
     it, a line with no date, an unparsable date, a key already past its end, and a private
     key that is not the one on the line are each a refusal that names the reason. The
     boundary is the binary's own: a licence is granting at its `not_after`, binaries refuse
     the key from 00:00 UTC on the day after the date, so `not_after` must be strictly before
     that instant (the last whole second of the end day passes, 00:00:00 UTC of the next day
     is refused; the zone of `not_after` does not matter, it is compared as an instant). The
     refusal names the key-id, its date, the requested `not_after`, and the two ways out (a
     shorter term, or a successor key whose line ends later); on success the tool prints the
     key's end and the margin in days. Only proof and test tokens signed with an embedded
     test key may use `--no-key-end-check`, which prints a WARNING and is refused together
     with `--deployment-id`, `--key-file`, `--key-line` and `--key-valid-until`. An
     already-expired proof token (`--days -60`) passes against a live key like any licence
     that ends early.
  2. Not built. The release key gate refuses to build when a purpose has no key valid for the
     whole support period of the line being built.
  3. Not built. A release built within a fixed margin of a key's end must embed the
     successor key (the margin is set when the rule is built).
  `deploy/trust/` holds no key yet.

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
   fingerprints. The check and the block to publish exist (TRUST-FP-CHECK-1, [Fingerprint
   reference](#fingerprint-reference)); still open: whether a release without a reference
   fails, how `release.yml` gets the reference, and signing the published block.

   Automated since TRUST-FP-RELEASE-1: `scripts/release/release-notes.sh` prints the block
   (update-key and licence-key fingerprints, copied from the reference file, never retyped)
   into the release body when `TRUST_FINGERPRINTS_REF` is set, and `server/Dockerfile` runs
   `trust-fingerprints.sh check-binary` on the server binary of a `v<digit>` tag build, with the
   reference passed as the build secret `trust_fingerprints`; `TRUST_FINGERPRINTS_REQUIRED=1`
   makes a missing reference fail both. Both are inert until the workflows pass the reference
   (`.github/**` is changed separately), and the real image build is still pending an e2e VM
   run. The block is not signed: it is published next to the binaries, not separately from them.

## Key fingerprint

The fingerprint of a trust key is the SHA-256 of the raw 32-byte Ed25519 public key (the bytes
the base64 in the key line decodes to, not that text and not a PEM file), written as 64
lowercase hex digits. `pkg/trust.Fingerprint` defines it; `keyorix trust keygen` and
`keyorix trust list` print it. The paper form is its first 32 hex digits in eight groups of
four (`21fe 31df a154 a261 ...`), a prefix of the full form. From a key line, with standard
tools:

```sh
printf '%s' '<base64>' | base64 -d | shasum -a 256
```

`keyorix trust list` prints key-id, purpose, validity end, whether the key is past it and the
fingerprint for the keys embedded in the binary it runs; `keyorix trust list deploy/trust` does
the same for the committed lines.

## Fingerprint reference

`make trust-keys-check` proves the committed keys are well formed; it cannot tell whether they
are the keys made at the key ceremony. A changed line in `update.pub` or `license.pub` in
`deploy/trust/` (or a `TRUST_*_KEYS` make variable) with another well-formed key passes it. The fingerprint check
compares the keys a build embeds with a reference file that is **not in this repository**,
written from the ceremony output on a second machine.

### Record it at the key ceremony

1. `keyorix trust keygen` prints each key's fingerprint (full and paper form) on the Mac.
2. On a machine other than the Mac (a second computer you control; not a copy made on the Mac),
   type the two full fingerprints from the keygen output into a plain text file, one
   `<purpose> <key-id> <fingerprint>` line per key:

   ```
   # Keyorix release trust key fingerprints, recorded at the key ceremony on <YYYY-MM-DD>
   update update-2026 <64 hex digits>
   license license-2026 <64 hex digits>
   ```

   `#` starts a comment. Fingerprints are 64 lowercase hex digits; the paper form (32 digits)
   is not accepted. A CRLF line end and a byte-order mark from another editor are fine.
3. Read the paper forms back against the keygen screen. Keep the file on that machine, and a
   second copy (paper, or a password manager entry) with the ceremony record. It is not secret;
   what matters is that nobody who can change the repository can change it.
4. After the public lines are committed, check them from the second machine:
   `make trust-fingerprints-check TRUST_FINGERPRINTS_REF=<file>` in a clone of the commit.

On rotation add the new key's line to the file (and remove the old one when its line leaves
`deploy/trust/`): the check fails on a key with no reference line and on a line with no key.

### Run it at release

`make release` runs `make trust-fingerprints-check` right after `make trust-keys-check`
(`scripts/release/trust-fingerprints.sh check`):

```sh
make release TRUST_FINGERPRINTS_REF=/path/to/fingerprints.txt TRUST_FINGERPRINTS_REQUIRED=1
```

- With a reference it prints `ok: <purpose> key "<key-id>" fingerprint <hex> matches the
  reference` per key, or stops the release naming the key-id for a key with no reference
  line, a reference line with no key, a different fingerprint, or a malformed reference line
  (not three fields, an unknown purpose, a fingerprint that is not 64 lowercase hex digits, a
  key listed twice). A reference path that does not exist, or a file with no line, stops it too.
- Without one it prints an `UNVERIFIED: no out-of-band fingerprint reference` banner and the
  fingerprints, and goes on. `TRUST_FINGERPRINTS_REQUIRED=1` makes that an error. The
  `release.yml` build passes no reference today, so its log shows the banner.
- It compares the key lists the build embeds (the Makefile's `TRUST_UPDATE_KEYS` and
  `TRUST_LICENSE_KEYS`), so a key set by a make variable is compared too. The digest is
  `pkg/trust.Fingerprint`, computed by `scripts/release/trustfp`.
- It covers the `make release` tarballs. The container image build (`server/Dockerfile`) runs
  `trust-keys.sh` only; `binary-readback.sh keys` ties a built binary to the key files, so
  reference -> key files (this check) -> binary (readback) is the full chain.

Before publishing a tag, run the check from the second machine against the tag:
`git checkout vX.Y.Z` in a clone there, then
`make trust-fingerprints-check TRUST_FINGERPRINTS_REF=<file> TRUST_FINGERPRINTS_REQUIRED=1`.

### Publish it

`make trust-fingerprints` prints a Markdown block (a heading, one line on what the fingerprint
is, and the `<purpose> <key-id> <fingerprint>` lines) for the release notes and the security
page. Users compare it with `keyorix trust list` on their binary. Paste it from the second
machine's run, not only from the release machine, so a wrong block cannot come from the
machine being checked.
