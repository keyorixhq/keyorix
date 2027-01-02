# Releasing Keyorix

Releases are automated: pushing a `vX.Y.Z` git tag is the only manual step. The
tag fires three workflows that publish everything a user consumes.

## Cut a release

The step-by-step order with exact commands, a local rehearsal and the post-tag
checks is [docs/releases/RELEASE-CHECKLIST.md](docs/releases/RELEASE-CHECKLIST.md).

1. Make sure `main` is green. If a patch release was cut from a side branch since
   the last minor, first run `scripts/changelog-dedupe.sh <previous-tag>` (add
   `--delete` to remove the fragments that release already published, or they print
   twice). Then assemble the changelog: run
   `scripts/changelog-assemble.sh vX.Y.Z` (optionally a second `YYYY-MM-DD`
   argument; default today). It merges every `changelog.d/*.md` fragment into
   `CHANGELOG.md` under a new `## vX.Y.Z — <date>` heading, keeps any legacy
   `## Unreleased` body under it, and deletes the fragments. Review the result
   and commit it. If fragments merged after that PR, run the same command again
   with the same version: it merges them into the existing `## vX.Y.Z` section
   (heading and date kept, bullets appended to the matching `### <Section>`)
   instead of refusing. `scripts/changelog-assemble.sh --check` validates fragments
   without changing anything (CI runs it on every PR). Normal PRs never edit
   `CHANGELOG.md`; they add a fragment (`changelog.d/README.md`).
2. (If the chart changed) bump `version`/`appVersion` in
   `deploy/helm/keyorix/Chart.yaml`.
3. Bump the image pins in `docker-compose.yml` (`keyorix-server` and `keyorix-web`)
   to the new version (no leading `v`: release `v0.3.0` -> image `0.3.0`), in the
   same PR as the `CHANGELOG.md` entry. `go test ./deploy/` (`TestComposeImagePinsMatchLatestRelease`)
   fails if the pins don't match the newest `## vX.Y.Z` heading in `CHANGELOG.md`.
   The images only exist once the tag is pushed, so tag right after that PR merges.
   **The first release after v0.95.3 only (done in v0.96.0; kept for the guard tests' wording):** in the same PR, fold
   `docker-compose.secure.yml` into `docker-compose.yml` and
   `keyorix.docker.secure.yaml` into `keyorix.docker.yaml`, delete both, and set
   the chart's `secureBaseline.enabled` default to `true` (SECURE-DEFAULT-1: the
   secure baseline needs an image newer than v0.95.3). `go test ./deploy/`
   (`TestComposeSecureBaselineFoldedAfterRelease`, `TestHelmSecureBaselineOnByDefaultAfterRelease`)
   fails until that is done.
   Also refresh `server/default.pgo` for the release (`docs/pgo.md`,
   `scripts/pgo/refresh.sh`); it is the server's profile-guided-optimisation input.
   **Install docs must match the release (checklist item).** README and `QUICK_START.md`
   at the release tag must match `main` for install commands, and every version they
   pin (`V=` in `QUICK_START.md`, the image pins in `docker-compose.yml`, the
   `git clone --branch vX.Y.Z` lines in `README.md` and `docs/SELF_HOSTING.md` §2, any
   `releases/download/` URL or image tag in `README.md`, `INSTALL-WITH-AI.md`,
   `docs/SELF_HOSTING.md`) must be the version being tagged. The v0.96.3 docs pointed at
   v0.96.0 and carried a README block that cannot work (INSTALL-CLEANROOM-1, F2/F3).
   Before tagging run `scripts/release/check-docs-version.sh vX.Y.Z` (intentional
   exceptions: `scripts/release/docs-version-exceptions.txt`) and read the install commands
   in README and `QUICK_START.md` once as a new user would.
   **INSTALL-WITH-AI.md pins after every release (the "first release after v0.96.3" rule,
   done in v0.97.0; the pin test's failure message still cites it):** after a release the
   page must carry the new tag, with the leading `v`, in both pins: `V=vX.Y.Z` (binary path)
   and `git clone --branch vX.Y.Z` (Compose path). The page needs at least those two pins.
   A pin older than the newest `## vX.Y.Z` heading of `CHANGELOG.md` fails
   `TestInstallWithAIPinsAreNotOlderThanLatestRelease` (`internal/docsdrift`). The "pinned
   tag vX.Y.Z" sentence in the "Docker Compose with PostgreSQL" section is optional, but
   when it is present it must name a tag the page pins, so re-pin it with the other two; the
   same test fails on a stale one, and `TestInstallWithAIPinCheckCatchesPlantedErrors`
   proves the checker does so and that a page without the sentence is a valid re-pin. Since
   v0.97.0 that sentence says the server-to-database connection is encrypted (the bundled
   database serves TLS): keep it only while that stays true at the new tag, and drop the
   sentence rather than leave it stale. The test cannot see a release whose CHANGELOG section
   exists only on its own tag: use `scripts/release/check-docs-version.sh vX.Y.Z` before
   tagging.
4. **Release gate (hard step, do not tag around it).** Run
   `scripts/release/check-release-blockers.sh` (it lists issues with `gh` and needs
   `GITHUB_TOKEN`/`GH_TOKEN` or a `gh auth login`; where `kgh` is installed and
   `GITHUB_ACTIONS` is unset it uses `kgh` instead, and `kgh` refuses to run inside a sandboxed
   session, which ends as exit 3). In a sandboxed session run the script outside the sandbox,
   or save the list first with a standalone `kgh issue list -R keyorixhq/keyorix --label
   release-blocker --state open --limit 100 --json number,title,url` into a file and run the
   script with `KRB_LISTER='cat <that file>'`: `KRB_LISTER` is a command the script runs
   itself (`bash -c`) that must print that JSON array on stdout, it is not a place to put
   `kgh`. With `KRB_LISTER` the script cannot check that the label exists (it prints a NOTE);
   save `kgh api repos/keyorixhq/keyorix/labels/release-blocker` into a second file and add
   `KRB_LABEL_CHECKER='grep -q "\"name\": *\"release-blocker\"" <that file>'` (exit 0 label found, 1
   missing, anything else unknown, all but 0 stop the gate). It lists the open issues labelled
   `release-blocker`, prints every one and exits 1 while any is open; exit 3 (list not
   obtainable) and 4 (no token) also mean stop: unknown is not a pass. The only ways past it
   are to fix the issue or for the maintainer to remove the label with a written reason on the
   issue. `scripts/release/check-release-blockers.sh --self-test` shows the red and green cases.
   `scripts/release/verify-release.sh --check-blockers` repeats the check as its first step
   (opt-in: a customer's verification of a published tag never runs it).
   **RC gate (hard step for a final tag, do not tag around it).** A final `vX.Y.Z` is tagged
   only after its last release candidate `vX.Y.Z-rc.N` has been through
   `scripts/release/rc-gate.sh vX.Y.Z-rc.N` (upgrade from the previous release to the RC and
   rollback by restore, on SQLite and PostgreSQL, on the RELEASED binaries), and
   `scripts/release/rc-gate.sh --check-result tmp/rc-gate-vX.Y.Z-rc.N/rc-gate-result.tsv vX.Y.Z-rc.N`
   exits 0: every leg PASS, no FAIL, no SKIP, not run with `--cli-bin`. Paste that result into
   the release PR. What each leg proves and what it does not:
   [docs/operator/upgrade-rollback.md](docs/operator/upgrade-rollback.md#the-rc-gate-one-command).
5. Tag and push:

   ```sh
   git checkout main && git pull
   git tag v0.3.0
   git push origin v0.3.0
   ```

That's it. Watch the runs under the repo's **Actions** tab.

## What the tag publishes

| Workflow | Trigger | Output |
|----------|---------|--------|
| `release.yml` → `build-and-release` | `v*` tag | CLI + server + keyorix-migrate binaries for linux/darwin × amd64/arm64 (`keyorix_<os>_<arch>`, `keyorix-server_<os>_<arch>`, `keyorix-server-airgap_<os>_<arch>` linux-only, `keyorix-migrate_<os>_<arch>`), one CycloneDX SBOM per binary (`<binary_asset_name>_sbom.cdx.json`, 14 total) plus one shared, production-scope frontend SBOM (`keyorix-server_frontend_sbom.cdx.json`, linked from all six server/server-airgap SBOMs — ADR-073), `checksums.txt` covering all 29 files, and `checksums.txt.sig`/`.pem` (cosign keyless signature). All 33 assets (14 binaries, 15 SBOMs, 4 signing files: `checksums.txt`, `.sig`, `.pem` and the Sigstore bundle `checksums.txt.sigstore.json`; 32 and no bundle up to v0.97.0) are attached to the GitHub Release, and one SLSA build-provenance attestation (14 subjects, the binaries) is written to GitHub's Attestations API (`gh attestation verify`). `keyorix-server-airgap` replaces the old `keyorix-server-lean` (ADR-109 step 6 — see CHANGELOG.md). |
| `release.yml` → `publish-chart` | `v*` tag | Helm charts `keyorix`, `keyorix-k8s-sync` and `keyorix-operator` pushed to `oci://ghcr.io/keyorixhq/charts` and cosign-signed (chart + app version = the tag without the `v`). Charts carry a signature only: no SLSA provenance and no SBOM. |
| `docker-publish.yml` | `v*` tag (and the nightly `main` build) | `ghcr.io/keyorixhq/keyorix-server` image tagged with the semver version (and `sha-<7>`), `linux/amd64` + `linux/arm64`. |
| `docker-publish.yml` | `v*` tag (and the nightly `main` build) | `ghcr.io/keyorixhq/keyorix-server` AIR-GAPPED variant, tagged `<version>-airgap` (ADR-109 step 6) — same multi-arch platforms and Trivy gates as the full image. |
| `docker-publish.yml` | `v*` tag (and the nightly `main` build) | `ghcr.io/keyorixhq/keyorix-web` image tagged with the same semver version, `linux/amd64` + `linux/arm64` — same workflow run, same tag (ADR-070). |
| `docker-publish.yml` | `v*` tag (and the nightly `main` build) | `ghcr.io/keyorixhq/keyorix-k8s-sync`, `keyorix-operator` and `keyorix-mcp` images, tagged with the same semver version (single runner platform, `linux/amd64`). |

Every image is pushed by digest first, then Trivy-scanned (HIGH/CRITICAL gate), carries a BuildKit SPDX SBOM and provenance in the index, a GitHub SLSA attestation and a keyless cosign signature (`docker-publish.yml@refs/tags/<tag>`), and only then gets its tags.

**Trivy flagged a base-image package: raise the apk floor.** The base images are pinned by
digest (`nginx:alpine@sha256:...` in `web/Dockerfile`, `alpine:3.24@sha256:...` in
`server/Dockerfile`, which also builds the server-airgap image), so a fix Alpine shipped
after that digest is not in the image. Add or raise a floor, `'pkg>=ver-rN'`, in the one
`apk add --upgrade` `RUN` line of each affected Dockerfile (single-quoted, sorted by
package, all on that one line), add the CVE ids to the comment above it, and raise the
matching minimum in `requiredApkFloors` in `deploy/web_dockerfile_floors_test.go` in the
same commit. That test fails PR CI if a required floor is removed or lowered, or if a
floor is unquoted, unsorted or split over lines; it does not check that the version exists
in the Alpine index or fixes the CVE (the nightly Trivy scan does). The server image
deletes its apk database, so Trivy cannot see its OS packages: there the floor
(`libcrypto3`, `libssl3`) is the only protection. Drop the floor, in the Dockerfile and in
`requiredApkFloors`, when the base digest is refreshed to one that ships the fixed version.
(IMAGE-TRIVY-DEC-2, #5064.)

**Supported build targets: Linux and macOS only (amd64/arm64).** Windows is not a
release target and the Go packages are not kept cross-compilable for it: on `main`,
`GOOS=windows go build` already fails for the server (`internal/secretenv`,
`internal/hardening`) and for the CLI (`cli/internal/securefiles`, `pkg/bundleverify`
use `golang.org/x/sys/unix`). Run the server and CLI on Windows through the Linux
container image or WSL. If Windows is ever added, it needs build-tagged unix/windows
implementations of those packages first.

The asset names produced by `make release` are exactly what `install.sh`
downloads — keep `make release`, `install.sh`, and any image references in sync.

## SLSA build provenance (ADR-109 step 6)

`release.yml` and `docker-publish.yml` each run `actions/attest-build-provenance`
(SHA-pinned) for every binary and image they publish — a separate mechanism from the
cosign keyless signature above, verifiable with `gh attestation verify` and documented
for customers in [SECURITY.md](SECURITY.md). After cutting a release, confirm the
attestations actually landed:

```sh
gh attestation verify dist/keyorix-server_linux_amd64 --owner keyorixhq
gh attestation verify oci://ghcr.io/keyorixhq/keyorix-server:<tag> --owner keyorixhq
```

A missing or failed attestation on a freshly-cut release means the `attestations: write`
permission was dropped from the job, or `actions/attest-build-provenance`'s step was
skipped/failed silently — check the workflow run's own logs for that step before
assuming the release itself is otherwise fine.

## After the release — verify it's consumable

```sh
# CLI installer (latest)
curl -fsSL https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh
keyorix --version          # → the new version

# Helm chart from the OCI registry
helm show chart oci://ghcr.io/keyorixhq/charts/keyorix --version 0.3.0
```

Then verify the published artifacts (checksums, cosign signatures, SLSA provenance, SBOMs,
image digests, chart signatures) with the release verifier:

```sh
scripts/release/verify-release.sh v0.3.0
```

It must exit 0. Exit 1 is a failed check; exit 2 means a check was skipped (a missing tool,
`--offline`), which is not a pass unless you read each SKIP and accept it. Options and the
offline procedure: `scripts/release/verify-release.sh --help` and
`docs/operator/verifying-releases.md`.

## Versioning

Semantic Versioning. New user-facing features → minor; fixes → patch; breaking
changes → major. The CLI/server embed the version via `-ldflags` at build time
(`make release VERSION=<tag>`), so `keyorix --version` reports the tag.
