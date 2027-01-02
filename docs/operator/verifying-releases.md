# Verifying a Keyorix release

Use this before you install or upgrade, and again whenever you mirror a release into
your own registry. It answers four questions with tools you control: is this the
release Keyorix published, was it built by Keyorix's release pipeline from the tagged
commit, does it carry the SBOMs and attestations it should, and did it pass the
vulnerability gate before it was tagged.

Everything here needs **read access only**. No registry login, no GitHub token, nothing
is installed or modified on the system being checked.

## What a release contains

| Artifact | Where | Signed / attested by |
|----------|-------|----------------------|
| 14 binaries: `keyorix`, `keyorix-server`, `keyorix-migrate` (linux and darwin, amd64 and arm64) and `keyorix-server-airgap` (linux only) | GitHub Release | listed in `checksums.txt`; SLSA provenance (GitHub attestation) names all 14 |
| 15 CycloneDX SBOMs (`<binary>_sbom.cdx.json`, plus one shared `keyorix-server_frontend_sbom.cdx.json`) | GitHub Release | listed in `checksums.txt` |
| `checksums.txt`, `checksums.txt.sig`, `checksums.txt.pem`, and in releases after v0.97.0 `checksums.txt.sigstore.json` (the Sigstore bundle of the same signing run) | GitHub Release | cosign keyless signature by `release.yml` at the tag |
| 6 container images: `keyorix-server`, `keyorix-server` (`<version>-airgap` tag), `keyorix-k8s-sync`, `keyorix-operator`, `keyorix-mcp`, `keyorix-web` | `ghcr.io/keyorixhq/<name>` tagged `<version>` (no `v`) and `sha-<7 chars>` | cosign keyless signature by `docker-publish.yml` at the tag; BuildKit SPDX SBOM and provenance attestations inside the image index; GitHub SLSA attestation |
| 3 Helm charts: `keyorix`, `keyorix-k8s-sync`, `keyorix-operator` | `oci://ghcr.io/keyorixhq/charts/<name>`, version and appVersion both `<version>` | cosign keyless signature by `release.yml` at the tag |

Images are pushed by digest first, scanned (Trivy, HIGH and CRITICAL, fixed
vulnerabilities only, every published platform), attested and signed, and only then
tagged. **A version tag that exists on an image therefore means the scan gate passed.**
A missing tag means the pipeline stopped before tagging.

"Keyless" means there is no long-lived signing key. The certificate names the GitHub
Actions workflow that signed, for example
`https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/v0.96.3`,
issued by `https://token.actions.githubusercontent.com`, and the signature is recorded
in the public Sigstore transparency log (Rekor).

## Tools

| Tool | Version | Needed for |
|------|---------|-----------|
| `curl`, `jq`, `sha256sum` (macOS: `shasum`) | any | the script itself, checksums |
| **`cosign`** | **>= 3** (3.0.6 was used for the v0.96.3 images and charts) | image and chart signatures (steps 4 and 5); also verifies `checksums.txt` (step 1) |
| `openssl` | any recent | the two partial signature checks that need no network |
| `gh` (logged in) | any recent | `gh attestation verify` (step 2, step 4); the script SKIPs without it |
| `oras` | >= 1.2 | resolving a chart's digest (step 5); copying images and charts into a mirror **with their signatures** (see the mirror section) |
| `docker buildx` | any recent | `imagetools inspect` (step 4) |

**Why cosign >= 3.** The release pipeline signs with two different cosign versions:

| Signed object | Signed by | Where the signature lives | Verifiable with |
|---------------|-----------|---------------------------|-----------------|
| `checksums.txt` (`.sig` + `.pem` assets) | cosign **2.5.2**, pinned in `release.yml` (cosign 3.1 changed the `sign-blob` flags) | two release assets | cosign 2.x **and** 3.x |
| 6 images, 3 Helm charts | cosign **3.x** (the `sigstore/cosign-installer` default; 3.0.6 for v0.96.3) | an **OCI referrer** next to the image (new Sigstore bundle format), not a `sha256-<digest>.sig` tag | **cosign >= 3 only** |

cosign 2.x looks for the old `.sig` tag, finds none and prints `Error: no signatures found`
for a perfectly good image. That message from cosign 2.x says nothing about the release.
`verify-release.sh` detects the cosign version: with cosign < 3 it still verifies
`checksums.txt`, but reports the nine image and chart signature checks as **SKIP**
("cosign ... is too old to see referrer signatures ... install cosign >= 3"), never as FAIL,
and exits 2.

## One command

```sh
scripts/release/verify-release.sh v0.96.3
```

The script is in the repository (and can be downloaded on its own from the tag). It
needs `curl`, `jq` and `sha256sum` (or `shasum`); `cosign` (>= 3), `openssl` and `gh` make
more checks possible. It prints one line per check and a verdict:

```
PASS  release.checksums.binaries    all 14 binaries match checksums.txt
FAIL  image.web.tag                 ghcr.io/keyorixhq/keyorix-web:0.96.3 not found (HTTP 404) - ...
SKIP  release.signature.cosign      cosign not installed ...
```

| Exit code | Meaning |
|-----------|---------|
| 0 | every check passed |
| 1 | at least one check **FAILED**: do not deploy until each FAIL is explained |
| 2 | no failure, but some checks **could not run** (a tool, a tool version or the network was missing, or the GitHub API rate limit was reached). This is not a pass; install the tool or run the printed command elsewhere |
| 3 | usage error or a required tool is missing |

Useful options: `--registry HOST/PATH` (your mirror), `--assets-dir DIR` (release files
you already downloaded), `--skip-binaries` (skip the ~540 MB of binaries; SBOMs are still
checked), `--offline` (never call api.github.com), `--cosign-args "..."` (extra cosign
flags), `--trusted-root FILE` (the Sigstore `trusted_root.json` that cosign uses for the
bundle check, see below), `--require-bundle` (the RC-gate mode: the bundle check must
PASS, see below). `scripts/release/verify-release.sh --help` lists all of them.

A release after v0.97.0 (v0.97.1, v0.98.0-rc.1, v1.0.0, ...) has 33 assets: the 32 of
earlier releases plus `checksums.txt.sigstore.json`, and the script requires all 33. If the
bundle is missing, `release.assets` and `release.signature.bundle` both FAIL, with or
without `--require-bundle` and `--allow-skip`: a release that lacks it is incomplete, not
old. Only v0.97.0 and earlier (and v0.97.0 release candidates) have 32 assets; for them
`release.signature.bundle` is a SKIP ("a release made before the bundle"), not PASS. That
SKIP is covered by `--allow-skip`, because `release.signature.cosign` still checks the
signer through `.sig`/`.pem`. A tag that is not `vX.Y.Z[-prerelease]` is refused.

`--skip-binaries` together with `--assets-dir DIR` is the air-gapped transfer of the signed
files and SBOMs without the binaries: `release.assets` passes with the 14 binaries absent
from `DIR` (#4269). The run ends INCOMPLETE (exit 2), never FAILED, because the binary
checksums were not checked (a binary that is in `DIR` is accepted but not hashed).

Open issues labelled `release-blocker` are not part of a verification: they are about the
next release, not the tag you check, and the script does not look at them unless a
maintainer passes `--check-blockers` before tagging (see `RELEASING.md`).

The GitHub API allows 60 anonymous requests per hour per IP address and one full run uses
about 12. When the limit is reached the affected checks are reported as SKIP ("GitHub API
rate limit reached"), not FAIL; set `GITHUB_TOKEN` (any token, no scopes) or wait, and
re-run.

## The same checks by hand

Check first that you have **cosign >= 3** (`cosign version`); see [Tools](#tools). Set the
version once:

```sh
TAG=v0.96.3; VER=${TAG#v}
ID=https://github.com/keyorixhq/keyorix/.github/workflows
ISS=https://token.actions.githubusercontent.com
```

**1. Release files match the signed checksums.**

```sh
gh release download "$TAG" -R keyorixhq/keyorix        # or download from the Releases page
# cosign >= 3 (cosign 2.x also verifies this one file; it cannot see the image signatures of steps 4 and 5)
V=$(mktemp -d)                    # private (0700) directory: the one copy that is verified AND used
cp checksums.txt checksums.txt.sig checksums.txt.pem "$V"/
cosign verify-blob \
  --certificate "$V/checksums.txt.pem" --signature "$V/checksums.txt.sig" \
  --certificate-identity "$ID/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer "$ISS" "$V/checksums.txt"
sha256sum -c "$V/checksums.txt"   # macOS: shasum -a 256 -c "$V/checksums.txt"
```

Check the files against the copy you verified, not against the downloaded `checksums.txt`
that a later step or another process could have replaced between the two commands (the
release scripts and the CLI do the same: they read the file once).

`checksums.txt` must list exactly 29 files (14 binaries, 15 SBOMs). This command needs
network access to the Sigstore services (trust root and transparency log); see the
air-gapped section for what you can do without.

For a release after v0.97.0 (33 assets) also run the bundle check below: it is part of
verifying `checksums.txt` (step 1), and a release without the bundle is incomplete.
`checksums.txt.sigstore.json` is the Sigstore bundle of the same signing run (signature,
certificate and the Rekor entry with its inclusion proof).
`verify-release.sh` checks it as `release.signature.bundle` with the same identity and
issuer:

```sh
cp checksums.txt.sigstore.json "$V"/
cosign verify-blob --new-bundle-format --bundle "$V/checksums.txt.sigstore.json" \
  --certificate-identity "$ID/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer "$ISS" "$V/checksums.txt"
# add --trusted-root trusted_root.json to use your own copy of the Sigstore trust root
```

`--new-bundle-format` is needed with cosign 2.x (cosign 3.x sets it by default). Without
`--trusted-root`, cosign gets the trust root from its TUF cache or the Sigstore TUF mirror.

**What the bundle check verifies offline.** With `--trusted-root trusted_root.json`,
cosign checks everything in the bundle against that file and contacts nothing: the
signature over `checksums.txt`, the Fulcio certificate chain, the signer identity and
OIDC issuer in the certificate, and the Rekor entry's inclusion proof and signed
timestamp against the Rekor public key. It does not query the Rekor log itself. The
`.sig`/`.pem` check (`release.signature.cosign`) has no Rekor proof in its files, so it
always needs the Rekor log online. On an isolated host that check FAILs, and the bundle
check is the only proof of who signed.

**cosign version for the bundle check.** verify-blob reads the Sigstore protobuf bundle
from cosign **2.4.0** (sigstore/cosign#3796). With `--trusted-root` you need **2.6.0**:
older versions still fetch the trust root from the Sigstore TUF mirror (sigstore/cosign#4347),
which an isolated host cannot reach. `verify-release.sh` reads the cosign version. With an
older cosign it reports `release.signature.bundle` as SKIP with the reason and the command
to run elsewhere, and does not attempt the check. cosign 3 covers every check.

**RC gate: `--require-bundle`.** Without the flag, no cosign or a cosign too old for the
bundle is a SKIP (a missing bundle is a SKIP only for v0.97.0 and earlier; after v0.97.0 it
is always a FAIL). With `--require-bundle` each of these is a FAIL (exit 1), so a
candidate is signed off only with a verified bundle. The flag changes nothing else.
`scripts/release/rc-gate.sh` passes it by default for every candidate after v0.97.0 and
downloads the bundle with the candidate. Setting `RC_GATE_VERIFY_ARGS` is not a way to
sign off: the gate counts that variable as a test hook, and a result made with it is not
eligible for sign-off.

**2. Binary provenance (which workflow run built it, from which commit).**

```sh
gh attestation verify keyorix-server_linux_amd64 --repo keyorixhq/keyorix
```

**3. SBOMs.** Each is a CycloneDX JSON document:

```sh
jq '{format: .bomFormat, version: .specVersion, components: (.components | length)}' \
  keyorix-server_linux_amd64_sbom.cdx.json
```

**4. Images: tag, signature, SBOM, provenance.** Repeat for `keyorix-server` (also with
the tag `$VER-airgap`), `keyorix-k8s-sync`, `keyorix-operator`, `keyorix-mcp`,
`keyorix-web`:

```sh
IMG=ghcr.io/keyorixhq/keyorix-server
DIGEST=$(docker buildx imagetools inspect "$IMG:$VER" --format '{{.Manifest.Digest}}')
# cosign >= 3 is required: the signature is an OCI referrer; cosign 2.x answers "no signatures found"
cosign verify \
  --certificate-identity "$ID/docker-publish.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer "$ISS" "$IMG@$DIGEST"
gh attestation verify "oci://$IMG@$DIGEST" --repo keyorixhq/keyorix
docker buildx imagetools inspect "$IMG:$VER" --format '{{ json .SBOM }}' | jq '.[] | .SPDX.packages | length'
docker buildx imagetools inspect "$IMG:$VER" --format '{{ json .Provenance }}' | jq 'keys'
```

Always verify the **digest**, then deploy that digest (or a tag you have confirmed
resolves to it).

**5. Helm charts.**

```sh
# cosign >= 3 is required here as well (referrer signature)
for c in keyorix keyorix-k8s-sync keyorix-operator; do
  CHART=ghcr.io/keyorixhq/charts/$c
  DIGEST=$(oras resolve "$CHART:$VER")
  helm show chart "oci://$CHART" --version "$VER" | grep -E '^(name|version|appVersion):'
  cosign verify --certificate-identity "$ID/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer "$ISS" "$CHART@$DIGEST"
  echo "$c verified: $CHART@$DIGEST"
done
```

`version` and `appVersion` must both equal `$VER`. As with images, verify the **digest**,
then deploy that digest (or a version you have confirmed still resolves to it:
`oras resolve "$CHART:$VER"` prints the same digest).

## What a failure means

| Check | A FAIL means | What to do |
|-------|--------------|-----------|
| `release.assets` | a file is missing, or an extra file is attached that `checksums.txt` does not cover | Do not install from this release. Report it; a missing file usually means the release job failed part-way |
| `release.checksums.*` | a downloaded file differs from the signed list | Re-download once over a trusted network. If it still differs, treat the file as tampered and do not run it |
| `release.signature.cosign` | the signature is not from Keyorix's release workflow at this tag, or the transparency-log entry is missing | Do not trust `checksums.txt`, so do not trust any file. Report it |
| `release.signature.bundle` | `checksums.txt.sigstore.json` is not a Sigstore bundle, cannot be read, does not sign this `checksums.txt`, or names another workflow, tag or OIDC issuer | Same as `release.signature.cosign`. A SKIP means cosign is missing, or the release predates the bundle (v0.97.0 and earlier) |
| `release.signature.cert` / `.offline` | the certificate names another workflow or tag, or `checksums.txt` was edited after signing | Same as above. These two run without cosign and without network |
| `release.sbom` | an SBOM is missing, empty or not CycloneDX | The release is incomplete for compliance use; report it |
| `release.provenance`, `image.*.slsa` | GitHub has no provenance for the file, or it names a different workflow, tag or digest | The artifact was not produced by the release pipeline, or the attestation step was skipped. Report it |
| `ci.*-run` | the release or image workflow did not finish successfully, or a scan, sign, tag or publish step did not succeed | Do not use artifacts from an unfinished pipeline |
| `image.*.tag` | the version tag does not exist | The image was never published, or the pipeline stopped at the vulnerability scan or signing step before tagging. Wait for a fixed release |
| `image.*.shatag` | the `sha-<7>` tag is missing or points to another digest than the version tag | The tags were assembled inconsistently; report it |
| `image.*.platforms` | the index lacks a platform (the full server, air-gapped server and web images are `linux/amd64` + `linux/arm64`) | You would get the wrong or no image on that CPU; report it |
| `image.*.sbom`, `image.*.buildkit-provenance` | the image index has no SPDX SBOM or provenance attestation for some platform | The image was built without attestations; report it |
| `image.*.signature`, `chart.*.signature` | no valid signature from `docker-publish.yml` / `release.yml` at this tag for that digest | Do not deploy that digest. If you mirrored the image, check that the signature was copied too (`cosign copy` and `crane copy` do **not** copy it; use `oras cp -r`, see below). With cosign < 3 these checks are SKIPped, not FAILed (see [Tools](#tools)) |
| `chart.*.version` | the chart's name, version or appVersion is not the release | Do not install that chart |

A **SKIP** is never a pass. Each SKIP line says what could not run and prints the exact
command to run somewhere that can.

## Verify a release offline

`keyorix verify-release <dir>` checks a downloaded release directory against its
`checksums.txt` with no network access, no login and no other tool. Put the 14 binaries,
the SBOMs and `checksums.txt` in one directory and run it:

```sh
keyorix verify-release ./release
```

```text
Checking ./release against checksums.txt ...
  ok        keyorix-migrate_darwin_arm64
  ok        keyorix_darwin_arm64
  ok        keyorix_darwin_arm64.sbom.cdx.json
CHECKSUMS OK: 3 files match checksums.txt.
SIGNATURE NOT VERIFIED: the signature of checksums.txt (no --trusted-root given). Only checksums were verified: the files are the ones checksums.txt lists; that proves nothing about who made checksums.txt. Add --require-signature to make this a failure.
```

(Real output, shortened to three files: a real release lists 29.) Exit code 0 here means
every file matched **and nothing more**: the signature was not checked, and the last line
says so. Add `--trusted-root` and `--tag` to check the signature too (see
[Signature, offline](#signature-offline)), and `--require-signature` when a script must
not accept an unsigned release (see [Requiring the signature](#requiring-the-signature)). On a directory where a file was changed, one was removed and one was added:

```text
Checking ./release-tampered against checksums.txt ...
  ok        keyorix-migrate_darwin_arm64
  MISMATCH  keyorix_darwin_arm64: sha256 is 281c42a7543428c3784e0f240ce30ae5c9e31dc621e623350df35790c9ea8595, checksums.txt lists 23e24e69323420cce3691df14bcae6f92dda77dd2abb0963bee674ef64f48ca5
  MISSING   keyorix_darwin_arm64.sbom.cdx.json: listed in checksums.txt but not in the directory
  EXTRA     stray.sh: in the directory but not listed in checksums.txt
Error: NOT VERIFIED: 1 mismatch, 1 missing, 1 extra (./release-tampered). Do not install these files; download the release again
```

The exit code is 1. There is no partial pass: any finding, or a `checksums.txt` that cannot
be read or parsed, fails the whole run.

**What it checks.** Every file in the directory is hashed (SHA-256) and compared in
constant time with the digest `checksums.txt` lists for it. It fails on: a different
digest, a listed file that is absent, a file in the directory that is not listed, a name
listed twice (also when only the letter case differs), a name that is absolute, contains
`/` or `\`, is `.` or `..`, or contains a space or any non-printable character (control
characters, including the C1 range, and format characters such as the right-to-left
override), a digest that is not 64 lowercase hex characters, a blank line, and any file,
or `checksums.txt` itself, that is a symlink. The order of lines in `checksums.txt` does
not matter. `checksums.txt.sig`, `.pem`, `.sigstore.json` and `.bundle` may sit in the
directory without being listed (they sign `checksums.txt`, so it cannot list them).
Any other file counts as unlisted, so remove a `.DS_Store` that Finder left in the
directory before you run the check. File names in the output are shown Go-quoted when
they contain a non-printable character, so a name in the directory cannot rewrite the
verdict on your terminal.

**What it does not prove.**

- **Who made `checksums.txt`**, unless you give `--trusted-root` (next section). Without
  it the command says `SIGNATURE NOT VERIFIED` on every successful run (and exits 0
  unless you pass `--require-signature`): an attacker who
  can replace the files can replace `checksums.txt` with them, so checksums alone only
  catch corruption and tampering after `checksums.txt` was obtained from a place you
  trust.
- **Reproducibility.** A matching digest says the files are the ones listed, not that
  they can be rebuilt from the source.
- **A SLSA level or build provenance.** Provenance is a separate GitHub attestation; this
  command does not read it.
- **That the release holds every file it should.** It checks the directory against its
  own `checksums.txt`, not against an expected file set. The script
  `scripts/release/verify-release.sh` additionally requires exactly the 29 files a
  release has. With `--tag`, the signature does pin the version: a `checksums.txt` signed
  for another tag is refused.

### Signature, offline

With `--trusted-root <file>` the command also verifies who signed `checksums.txt`, still
with no network access, using a verifier built into `keyorix` (Go standard library only).
It needs three things in addition to the files:

- **A Sigstore bundle over `checksums.txt`**: `checksums.txt.sigstore.json` (or
  `checksums.txt.bundle`) in the directory, or any path given with `--bundle`. The release
  workflow writes `checksums.txt.sigstore.json` with `cosign sign-blob --new-bundle-format
  --bundle`, stops if the file is empty, and uploads it with the other `dist/*` files
  (`.github/workflows/release.yml:187-197`, held by
  `TestReleaseSignsChecksumsWithOfflineBundle` in `scripts/release/release_workflows_test.go`).
  This step was added on 2026-12-21, after v0.97.0: v0.97.0 and earlier releases ship only
  `checksums.txt.sig` and `.pem`, cannot be verified offline, and the command says so
  (`bundle-missing`) instead of skipping the check. Verify such a release with cosign on a
  connected host as described above.
- **A Sigstore trusted root** (see below).
- **The tag you downloaded**, `--tag vX.Y.Z`. The signer must then be exactly
  `https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/vX.Y.Z`
  with the OIDC issuer `https://token.actions.githubusercontent.com`.
  `--certificate-identity` and `--certificate-oidc-issuer` override the two; both are
  matched exactly (no prefix, pattern or case folding).

```sh
keyorix verify-release ./release --trusted-root trusted_root.json --tag v1.2.3
```

```text
Verifying the signature of checksums.txt with release/checksums.txt.sigstore.json against trusted root trusted_root.json (offline) ...
  signed by https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/v1.2.3 (issuer https://token.actions.githubusercontent.com), logged in Rekor at 2026-06-01T12:01:00Z (entry 1005)
Checking ./release against checksums.txt ...
  ok        keyorix_linux_amd64
  ok        keyorix_linux_amd64.sbom.cdx.json
CHECKSUMS OK: 2 files match checksums.txt.
SIGNATURE VERIFIED: checksums.txt was signed by https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/v1.2.3 and recorded in the transparency log; the files are the ones it lists.
```

(Real output on the test suite's signing fixture, not a published release.) With the
wrong tag, the signature is refused before any file is looked at, and the exit code is 1:

```text
Error: NOT VERIFIED: signature (wrong-identity): signed by "https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/v1.2.3", not by the required identity "https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/v1.2.4". Do not install these files
```

**What the signature check verifies.** All of these must hold, or the run fails with one
reason in parentheses:

| Check | Reason on failure |
|-------|-------------------|
| The bundle is a v0.3 Sigstore bundle with a Fulcio certificate and a message signature (not a key, not a DSSE attestation) | `bundle-invalid`, `bundle-missing` |
| Its digest is the SHA-256 of this `checksums.txt`, and the ECDSA P-256 signature over the file verifies with the certificate key | `artifact-mismatch`, `bad-signature` |
| The certificate chains to a Fulcio CA in the trusted root, and the chain was valid, and the CA trusted, at the time Rekor logged the entry | `certificate-chain`, `certificate-time`, `trusted-root-stale` |
| The certificate is a code-signing certificate (EKU) | `wrong-eku` |
| Its SAN and OIDC issuer equal the required ones exactly; a certificate with more than one SAN is refused | `wrong-identity`, `wrong-issuer` |
| It carries an embedded SCT from a CT log in the trusted root, verified over the rebuilt precertificate | `sct` |
| The bundle holds a Rekor entry from a log in the trusted root, whose signed entry timestamp verifies, whose body records this signature, certificate and digest, whose inclusion proof leads to the checkpoint root, and whose checkpoint is signed by that log | `no-tlog-entry`, `bad-set`, `tlog-body-mismatch`, `bad-inclusion-proof`, `bad-checkpoint` |

`checksums.txt` is read once: the signature is verified over those bytes, and the files
are then checked against the list in the same bytes, so a `checksums.txt` that changes on
disk during the run is never used. `SIGNATURE VERIFIED` is printed only when both passed.

### Requiring the signature

A checksums-only run exits 0, so a script that looks only at the exit code cannot tell it
from a signed one. `--require-signature` closes that: the command exits non-zero unless
the signature of `checksums.txt` was verified.

```sh
keyorix verify-release ./release --require-signature --trusted-root trusted_root.json --tag v1.2.3
```

| Situation | Exit code | Output |
|-----------|-----------|--------|
| Signature good, every file matches | 0 | `SIGNATURE VERIFIED` |
| Signature bad (wrong tag or issuer, `checksums.txt` changed after signing, stale trusted root) | 1 | `NOT VERIFIED: signature (<reason>)`, no pass line |
| No signature bundle in the directory and none given with `--bundle` | 1 | `NOT VERIFIED: signature (bundle-missing)` |
| `--trusted-root` file missing or unreadable | 1 | `NOT VERIFIED: signature (trusted-root-invalid)` |
| `--trusted-root` not given | 2 | `--require-signature needs --trusted-root ... nothing was checked`; no file is hashed |

Without `--require-signature` the behaviour is unchanged: an unsigned run exits 0 and its
last line says `SIGNATURE NOT VERIFIED` and that only checksums were verified. The flag
adds no check of its own; it only turns "no signature was checked" into a failure.

**Not supported (refused, never skipped):** bundles whose transparency-log entry has no
signed entry timestamp (Rekor v2 entries) and keys other than ECDSA P-256. Should the
release workflow switch to such bundles, this command refuses them until it is updated;
cosign on a connected host still works.

**Trusted root.** A Sigstore trusted root (`trusted_root.json`) is a snapshot of the
certificate authorities, CT logs and Rekor keys of the Sigstore public-good instance. Get
it on a connected host and carry it across with the release:

```sh
cosign initialize        # cosign >= 3; refreshes the TUF cache from tuf-repo-cdn.sigstore.dev
cp ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json .
```

`cosign initialize` checks the file against Sigstore's TUF metadata; a copy from anywhere
else is only as trustworthy as where you got it. A root fetched long ago can lack a key
Sigstore has since rotated in: a recent release then fails with `trusted-root-stale`,
and the error lists the time windows the root does cover. It can equally keep trusting a
key Sigstore has since retired. Refresh it before each verification on an isolated host.

## Air-gapped or mirrored registries

The idea: verify on a connected host, copy the verified artifacts **together with their
signatures** into your registry, then check the mirror from inside the isolated network.
Read the limits first; they decide what "verified" can mean inside.

**What works without the internet today, and what does not**

| Works with no network | Does not work with no network today |
|-----------------------|-------------------------------------|
| `release.checksums.*` (every file against `checksums.txt`), `release.assets`, `release.sbom` | **Verifying the signature of `checksums.txt` with cosign.** Neither `--offline` nor `--insecure-ignore-tlog=true` makes this work (details below) |
| `release.signature.cert` (PARTIAL: the certificate *claims* the right workflow and tag) and `release.signature.offline` (the signature matches the certificate's key over `checksums.txt`, checked with `openssl`). Neither proves who signed | Anything that calls api.github.com: workflow-run evidence, GitHub SLSA attestations, binary provenance (SKIPped with `--offline`) |
| On a mirror: `image.*.tag`, `.platforms`, `.sbom`, `.buildkit-provenance`, `chart.*.version` (registry content only) | cosign verification of image and chart signatures: it needs a Sigstore trust root. A transferred-trust-root flow (cosign 3 `--trusted-root` with a root copied from a connected host) is **untested, pending e2e VM**; treat it as unavailable |

`release.signature.cert` and `.offline` are reported as PARTIAL, consistency only. **Without
cosign they prove nothing about who signed.** They show what the certificate *claims* (the
workflow and the issuer) and that the signature matches the certificate's own key. Anyone can
make a self-signed certificate that claims the release workflow and sign forged files with
it, and both checks pass. Only cosign checks that the certificate chains to Sigstore's Fulcio
and that the signature was publicly logged. For that reason the script never lets a SKIPped
cosign signature check count as verified: `--allow-skip` does not cover it, whether cosign is
missing or too old or the registry (or one image or chart tag) gave no answer, and the exit
code stays 2 (INCOMPLETE). The one exception is a scope you choose yourself:
`--skip-images` / `--skip-charts` leave those signatures out, `--allow-skip` then covers
them, and the summary says `SCOPE REDUCED`.

**`--insecure-ignore-tlog` does not verify `checksums.txt` offline.** The signature in
`checksums.txt.sig` was made with a Fulcio certificate that is valid for only ten minutes.
Verifying it later needs proof that it was made while the certificate was valid, which is
a signed timestamp from the Rekor transparency log. `checksums.txt.sig` and `.pem` do not
carry that proof, so cosign must either ask Rekor (network) or fail: with
`--insecure-ignore-tlog=true` and a complete local trust root the result is
`expected a signed timestamp to verify an expired certificate`. Without a local trust root
cosign also tries to download one and fails earlier. `--offline` is deprecated in cosign 3
and does not help either. Tested on v0.96.3 with cosign 2.5.2 and 3.0.6 in an empty
network namespace: every variant fails.

**Fully offline verification of `checksums.txt` needs a Sigstore bundle**
(`checksums.txt.sigstore.json`: signature, certificate and the Rekor entry in one file). The
release pipeline publishes it for every release tagged after 2026-12-21 (see "Signature,
offline" above); v0.97.0 and earlier do not have it. For those releases the strongest
offline statement is: *I verified the full cosign signature on a
connected host, and the files here match the `checksums.txt` that run verified*. For a
release that has the bundle, `verify-release.sh --trusted-root trusted_root.json` checks it
with cosign (`release.signature.bundle`; cosign >= 2.6.0, see "What the bundle check
verifies offline" above), and `keyorix verify-release --trusted-root` checks it with no
other tool. On an isolated host the command is:

```sh
scripts/release/verify-release.sh "$TAG" --offline --assets-dir "$PWD" \
  --trusted-root trusted_root.json --skip-images --skip-charts
```

Expect `release.signature.bundle` to PASS and `release.signature.cosign` to FAIL: the
`.sig`/`.pem` check needs the Rekor log. A real run of this command has not been done yet,
because no published release carries the bundle so far. The two
partial checks add nothing to that on their own. Do the connected-host run (below), keep its output, and compare the
digests it prints with the ones the isolated run prints.

**On a connected host**

```sh
TAG=v0.96.3; VER=${TAG#v}; MIRROR=registry.internal.example:5000/keyorix
SRC=ghcr.io/keyorixhq
mkdir release && cd release
gh release download "$TAG" -R keyorixhq/keyorix
set -o pipefail   # without it the pipeline reports tee's exit code, not the script's
../scripts/release/verify-release.sh "$TAG" --assets-dir "$PWD" | tee ../verify-connected.txt   # needs cosign >= 3; must exit 0
COMMIT=$(gh api "repos/keyorixhq/keyorix/commits/$TAG" --jq .sha); SHA7=${COMMIT:0:7}         # the commit the tag points to
```

**Copy images and charts with a referrer-aware tool.** The cosign 3 signature and the
GitHub SLSA attestation of an image are OCI *referrers*: separate manifests that point at
the image digest. A copy must carry them, and it must keep the digest (the signature is
over the digest). Tested on v0.96.3, with the results on a local `registry:2`:

| Copy method | Digest kept | Signature (referrer) copied | `cosign verify` on the copy |
|-------------|-------------|-----------------------------|------------------------------|
| `oras cp -r` (oras 1.2.3) | yes | **yes** | **OK** (images, multi-arch image, chart) |
| `cosign copy` (3.0.6) | yes | **no** | `no signatures found` |
| `crane copy` (0.20.6) | yes | **no** | `no signatures found` |
| `helm pull` + `helm push` (charts) | **no** (new digest) | no | cannot apply: the digest is different |

`skopeo copy --all` (copies every manifest of a multi-arch index; whether it also carries the
OCI referrers, and so the signature, depends on the skopeo version) is **untested, pending
e2e VM**: do not use any tool for mirroring until `cosign verify` passes on its output. An
index copy without `--all` copies one platform only and changes what the digest means. The
guide previously said `cosign copy` copies signatures and that
mirrored copies keep their digests; both are wrong for these releases.

Use `oras cp -r` (`-r` copies the referrers). One command copies the version tag **and**
the `sha-<7>` tag, so `verify-release.sh --commit` can check both:

```sh
for img in keyorix-server keyorix-k8s-sync keyorix-operator keyorix-mcp keyorix-web; do
  oras cp -r "$SRC/$img:$VER" "$MIRROR/$img:$VER,sha-$SHA7"
done
oras cp -r "$SRC/keyorix-server:$VER-airgap" "$MIRROR/keyorix-server:$VER-airgap,sha-$SHA7-airgap"
for c in keyorix keyorix-k8s-sync keyorix-operator; do
  oras cp -r "$SRC/charts/$c:$VER" "$MIRROR/charts/$c:$VER"
done
```

Add `--to-plain-http` for a mirror that speaks http, and `oras login "${MIRROR%%/*}"` first
if it needs credentials. The mirror must accept OCI artifacts with referrers; the local
`registry:2` used for the test (no OCI 1.1 referrers API) works. After copying, `oras
discover "$MIRROR/keyorix-k8s-sync:$VER"` must list a `application/vnd.dev.sigstore.bundle`
referrer, and `crane digest "$MIRROR/keyorix-k8s-sync:$VER"` must equal the digest printed by
the connected-host run. A chart is copied unchanged, so `helm pull` / `helm install` from
the mirror give exactly the signed chart.

**No network path between the two sides.** Copy to files, carry them across, copy into the
mirror (tested the same way: digests equal, `cosign verify` OK on the result):

```sh
# connected host
oras cp -r "$SRC/keyorix-k8s-sync:$VER" --to-oci-layout "layouts/keyorix-k8s-sync:$VER"    # one layout directory per artifact
oras cp -r "$SRC/charts/keyorix:$VER"   --to-oci-layout "layouts/chart-keyorix:$VER"
# isolated side, after carrying layouts/, release/ and verify-connected.txt across
oras cp -r --from-oci-layout "layouts/keyorix-k8s-sync:$VER" "$MIRROR/keyorix-k8s-sync:$VER,sha-$SHA7"
oras cp -r --from-oci-layout "layouts/chart-keyorix:$VER"    "$MIRROR/charts/keyorix:$VER"
```

Repeat for the other images (use a separate layout directory for the `-airgap` image).

**Inside the isolated network**

```sh
scripts/release/verify-release.sh "$TAG" \
  --registry "$MIRROR" --assets-dir ./release --offline --no-cosign \
  --commit "<the 40-character $COMMIT of the connected host; the source.commit line of verify-connected.txt>"
```

`--no-cosign` is deliberate: without network cosign fails on the trust root, and the
script would print a FAIL that says nothing about the release. With it, the signature
checks are SKIPped and the verdict is INCOMPLETE (exit 2), also with `--allow-skip`. That
exit 2 is expected here: the signatures were verified on the connected host, not inside.
Do not treat exit 0 as required, and do not script around the 2. `--registry` points images and charts
at the mirror (`--plain-http` for an http-only mirror; `REGISTRY_USER` /
`REGISTRY_PASSWORD` if it needs read credentials). `--commit` makes the `sha-<7>` tag check
run; **without `--commit`, that check is a SKIP**, which is the alternative if you did not
copy the `sha-<7>` tags. Offline, `source.commit` is a SKIP either way: with `--commit` it
says ASSERTED, because nothing inside can check the value you typed. On a connected host
the script compares `--commit` with the commit the tag points to and FAILs on a mismatch.

What this proves inside: the files match `checksums.txt`, the mirror holds the tags,
platforms and BuildKit SBOM/provenance attestations, and (compare the `image.*.tag` and
`chart.*.version` digests with `verify-connected.txt`) the mirrored digests are the ones
whose signatures you verified on the connected host. Trust in `checksums.txt` itself comes
**only** from the connected-host cosign run: compare `sha256sum checksums.txt` on both sides.
The `release.signature.cert` and `.offline` PASS lines inside do not prove who signed (a
self-signed certificate passes them). What it does not prove inside: who signed, the
Sigstore chain and the transparency-log entry, until `checksums.txt.bundle` is published.

Offline flags vary between cosign versions. Whatever you choose, confirm it against a
known-good tag in your environment before relying on it for a release you have not seen.
Offline steps that need a Sigstore trust root (`--trusted-root`, `cosign initialize` from a
copied TUF root) have not been run end to end: **pending e2e VM**.

## Limits of this check

- It proves provenance and integrity, not safety. It does not scan for vulnerabilities
  (the pipeline's Trivy gate does, and the script checks that the gate ran and passed).
- Evidence that comes from GitHub (workflow runs, attestations) is only as trustworthy
  as GitHub; the cosign checks do not depend on it. The openssl checks do not depend on
  GitHub either, but they do not prove who signed (see above).
- The script knows the expected file and image lists for the current release layout. If
  a release legitimately adds an artifact, the script reports it as `unexpected` until it
  is updated; that is deliberate, because an attachment not covered by `checksums.txt`
  is exactly what an attacker would add.
