# Release checklist (cut vX.Y.Z)

Written from RELEASE-DRYRUN-1 (2026-10-17): every command below was run for real
against `main` with nothing published, tagged or pushed, except the steps marked
**tag-time** and **after the tag**, which only the real release can exercise.
[RELEASING.md](../../RELEASING.md) says what the tag publishes; this page is the
order of work and the exact commands. Replace `X.Y.Z` / `PREV` (the last tag, for
example `v0.96.1`) throughout.

## 0. Before you start

- [ ] Every PR the release notes call *pending* is merged or dropped, and the notes
      are re-checked against `git log PREV..origin/main --first-parent` (a PR merged
      after the draft was written is not in it).
- [ ] `main` is green: `gh run list --branch main --limit 5`.
- [ ] Mutation check on the security packages (`./internal/crypto` alone takes over
      20 minutes on a laptop and `./internal/auditverify` about 11; the seven packages
      in the first table below take about 9 minutes together and netutil 5 more, so plan for
      over 45 minutes in total, and run the packages one at a time; the weekly mutation run is stopped as of 2026-10-23 and would only cover
      `internal/core` and `internal/storage/store`):
      `GOMAXPROCS=2 gremlins unleash --workers 2 ./internal/crypto` and the same for
      `./internal/keyfiles`, `./internal/securefiles`, `./internal/recoverykey` and
      `./internal/evidencesink`, `./internal/netutil` and `./internal/serverguard`, `./internal/solewriter`, `./internal/core/rules`, `./internal/identity`, `./internal/auditverify` (the latter also covers `anchorbundle`; use `--workers 1` for securefiles: its RLIMIT tests
      are process-wide). Test efficacy must not be lower than the last recorded
      value (2026-10-23: crypto 98.8% after #3612, keyfiles 100%, securefiles 98.3% (96.6% on macOS, see below),
      recoverykey 82.4%, evidencesink 100%, netutil 100%, auditverify 99.55%, serverguard 100%, solewriter 99.26% (both without a Postgres DSN), core/rules 98.19%, identity 100%; the three remaining crypto survivors are
      equivalent mutants listed in `internal/crypto/mutation_equivalents_test.go`, the
      rest are listed as equivalent in the MUTANT-SEC-1 commits and `run-mutation.sh`
      holds the floors).
      Add `./internal/secretenv` and `./internal/saml` once their mutants are
      reachable (today most are not covered). Record the new numbers here when they
      change.

      Measured 2026-12-04 (RELEASE-MUTATION-CHECKS-DEC-1; one Apple Silicon Mac,
      darwin/arm64, shared with other sessions, so these are measurements on that
      machine, not benchmarks; the gremlins binary reports `dev`, no Postgres DSN):

      | Package | Workers | Wall time | Killed | Lived | Not covered | Efficacy |
      |---|---|---|---|---|---|---|
      | `internal/keyfiles` | 2 | 1 min 49 s (2 min 13 s with the new tests) | 180, then 185 | 5, then 0 | 16 | 97.30%, then 100% |
      | `internal/securefiles` | 1 | 1 min 10 s | 56, then 57 | 3, then 2 | 2 | 94.92%, then 96.61% |
      | `internal/recoverykey` | 2 | 16 s | 14 | 3 (equivalent) | 0 | 82.35% |
      | `internal/evidencesink` | 2 | 1 min 25 s | 68 | 0 | 2 | 100% |
      | `internal/serverguard` | 2 | 1 min 37 s | 29 | 0 | 30 | 100% |
      | `internal/core/rules` | 2 | 1 min 43 s | 109 | 2 (equivalent) | 9 | 98.19% |
      | `internal/identity` | 2 | 10 s | 8 | 0 | 1 | 100% |

      Measured 2026-12-08 (RELEASE-TAILS-3; same kind of machine, one Apple Silicon Mac,
      darwin/arm64, shared with other sessions, `origin/main` `5cb31c93a`, gremlins `dev`,
      `GOFLAGS=` empty, `--workers 2 --timeout-coefficient 10`, no Postgres DSN; again
      measurements on one machine, not benchmarks):

      | Package | Workers | Wall time | Killed | Lived | Not covered | Efficacy |
      |---|---|---|---|---|---|---|
      | `internal/netutil` | 2 | 5 min 21 s | 191 (4 timed out, not counted) | 13 | 24 | 93.63% |
      | `internal/auditverify` | 2 | 11 min 29 s | 500 | 14 | 60 | 97.28% |
      | `internal/solewriter` | 1 | 7 min 18 s | 209 (6 timed out, not counted) | 4 (equivalent) | 280 | 98.12% |

      Both measured packages are **below** the values recorded on 2026-10-23 (netutil 100%,
      auditverify 99.55%); netutil's survivors are in `mysqlguard.go`, `mysqlguard_tls.go`
      and `respguard.go`. This checklist's rule (not lower than the last recorded value)
      is therefore not met on `main` for these two packages until the survivors are
      killed or listed as equivalent. The `solewriter` row was measured with
      `--workers 1`, not 2 (MUTANT-SOLEWRITER-1, no Postgres DSN; with a DSN one pass
      of the package takes about 4 min here, and two full mutation runs with a DSN
      did not complete: mutants in `fence.go` and `poller.go` hung the suite until
      the gremlins timeout). Its 98.12% is
      below the 99.26% recorded on 2026-10-23, but its four survivors are exactly the
      equivalent mutants in `internal/solewriter/mutation_equivalents_test.go`, and
      the six timed-out mutants are loops that spin without allocating (three run by
      hand peaked under 40 MiB; the other three are in functions that allocate
      nothing), which gremlins ends by its timeout and counts as neither killed nor
      lived. A mutant that spins while allocating now ends the
      test binary at 96 MiB of heap (`runaway_guard_test.go`).

      Re-measured 2026-12-18 (MUTATION-SURVIVORS-1; same machine kind and flags,
      `origin/main` `7beb3c6c3`, run on a RAM-disk export of the tree):

      | Package | Workers | Wall time | Killed | Lived | Not covered | Efficacy |
      |---|---|---|---|---|---|---|
      | `internal/netutil` | 2 | 7 min 21 s | 197 (4 timed out, not counted) | 13 (equivalent) | 34 | 93.81% |
      | `internal/auditverify` | 2 | 52 min 45 s | 593 | 30 | 107 | 95.18% |

      Outcome, which closes the "not met" note above for these two packages:
      `internal/netutil`'s 13 survivors are exactly the equivalent mutants in
      `internal/netutil/mutation_equivalents_test.go` (lines updated), so the expected
      value for this command is 93.81% with those 13 lived, not the 100% of 2026-10-23.
      `internal/auditverify`: 23 of the 30 are killed by
      `mutation_survivors_anchor_internal_test.go` and
      `mutation_survivors_anchor_dir_test.go` (each shown red against its mutant), and
      the other 7 are listed with the reason in
      `internal/auditverify/mutation_equivalents_test.go`; the next full run should
      report 8 lived, the listed equivalents and nothing else (those 7 plus
      `sqlite_wal_copy.go:157:37`, which that run counted as killed but which lives
      when applied alone). A survivor not listed in a package's
      `mutation_equivalents_test.go` fails this check.

      The two `securefiles` survivors are the fsync error returns of
      `SecureWriteFileSync` and `SecureCreateFileSync`: no write can pass open,
      chmod and write and then fail fsync on macOS (fsync on a FIFO succeeds
      there), so the 98.3% recorded earlier is a Linux value (the Linux-only
      FIFO test reaches `SecureWriteFileSync`'s). Below 98.3% on a Mac is not by
      itself a regression; check the two survivors are those lines.

      The release rehearsal RELEASE-PREP-DEC-2 ran only `./internal/crypto`, on the
      assembled tree: 98.82% efficacy (recorded 98.8%), and it took over 20 minutes
      wall, so the old "about 4 minutes for all" claim was wrong for that package
      alone. It did not run the other packages (keyfiles, securefiles, recoverykey,
      evidencesink, netutil, serverguard, solewriter, core/rules, identity,
      auditverify). Every package now has a measured wall time.
      The measured ones other than crypto add up to about 25 minutes (8 min 10 s
      for the first table with keyfiles at 1 min 49 s, plus netutil and
      auditverify); with crypto's 20+ minutes that is over 45 minutes, and
      solewriter (7 min 18 s without a Postgres DSN) is not in that sum.

      Running one package fast (commands that worked on that Mac):
      - `GOMAXPROCS=2 gremlins unleash --workers 2 --timeout-coefficient 10 -o <file>.json ./internal/<pkg>`
        run from the repo root; the coefficient keeps a loaded machine from turning
        kills into `TIMED OUT` (not counted in the efficacy). If most mutants come
        back `TIMED OUT`, the machine is busy: rerun, do not read the efficacy.
      - `GOFLAGS=-count=1` for `./internal/securefiles` (with `--workers 1`): its
        RLIMIT test leaves a file-size limit that makes Go's cached-run test log fail
        ("file too large") and the coverage step abort.
      - `GOFLAGS=` (empty) when the machine-wide `GOFLAGS` has `-trimpath`: it
        breaks tests that locate their sources.
      - gremlins edits the sources in place: use a clone of its own, one package at
        a time, and `df -h` first (the Go cache fills fast).
- [ ] If the release is meant to ship linux/arm (armv7): the Makefile `release`
      target and `_sbom-generate` have the targets (they did not at v0.97.0 prep;
      `make release` builds linux/darwin × amd64/arm64 only), `install.sh` maps
      `armv7l` to the asset name, and the 29-file count in SECURITY.md / RELEASING.md
      is updated.

## 1. The release PR (one PR, based on main)

```sh
git fetch origin --tags
git switch -c release/vX.Y.Z origin/main
scripts/preflight.sh
```

1. **Drop fragments a patch release already published.** A side-branch release
   (v0.96.1) has its CHANGELOG section only on its own tag, so the same fragments
   still sit on main and would print twice.

   ```sh
   scripts/changelog-dedupe.sh PREV            # lists "duplicate" / "partial"
   scripts/changelog-dedupe.sh --delete PREV   # git rm the duplicates; partial ones: edit by hand
   ```
2. **Assemble the changelog** and review `git diff CHANGELOG.md`:

   ```sh
   scripts/changelog-assemble.sh --check
   scripts/changelog-assemble.sh vX.Y.Z YYYY-MM-DD
   ```
3. **Bump the pins** to `X.Y.Z` (no `v`): the two `ghcr.io/keyorixhq/keyorix-{server,web}`
   lines in `docker-compose.yml`, and `version` / `appVersion` in
   `deploy/helm/keyorix/Chart.yaml` (the other two charts are versioned by the tag at
   publish time). Check that the guard goes green:

   ```sh
   go test ./deploy/ -count=1        # TestComposeImagePinsMatchLatestRelease: red once step 2 has put
                                     # "## vX.Y.Z" at the top of CHANGELOG.md, until the pins match
   ```
   Also move the `vPREV` pins in the install docs to this release, and check that **README
   and `QUICK_START.md` at the release tag match `main` for install commands** (v0.96.3
   shipped docs pointing at v0.96.0 and a README block that cannot work: INSTALL-CLEANROOM-1
   F2, F3). On main after v0.97.0 the pins are 8 lines in 6 files: `README.md` (the `git clone
   --branch` line), `QUICK_START.md` and `INSTALL-WITH-AI.md` (`V=`; the latter also a clone
   line), `docs/SELF_HOSTING.md` (clone line), `docs/operations/quickstart-60s.md` (`V=`) and
   the two image lines of `docker-compose.yml`. Move them with the script, then let the
   checker confirm:

   ```sh
   scripts/release/bump-pins.sh vX.Y.Z            # rewrites exactly the pins the checker checks, then runs it
   scripts/release/check-docs-version.sh vX.Y.Z   # every install-doc pin must equal the tag; lists each file:line that does not
   ```
   `bump-pins.sh` takes only `vMAJOR.MINOR.PATCH` (it refuses `0.98.0`, `v0.98` and `v0.98.0-rc1`
   and touches nothing), rewrites only the version number inside a pin (the `v` prefix and the
   `-airgap` image suffix stay; prose such as "checked in v0.97.0" is not a pin and is left
   alone), is idempotent, works on macOS and Linux (perl, no `sed -i`) and exits non-zero if
   the checker still finds a stale pin afterwards. Review `git diff` once: the intended result
   is the 8 lines listed above. `scripts/release/bump-pins-selftest.sh` proves it on a copy of
   the real docs (the checker fails for a new tag before the script and passes after).
   The checker covers README, QUICK_START, INSTALL-WITH-AI, `docs/SELF_HOSTING.md`,
   `docs/operations/quickstart-60s.md` and the compose files; intentional exceptions go in
   `scripts/release/docs-version-exceptions.txt` with a reason (the script leaves those lines
   alone too). It checks versions only: also read the install commands in README and
   `QUICK_START.md` once as a new user would.
4. **Refresh `server/default.pgo`** (`docs/pgo.md`, `scripts/pgo/refresh.sh`). Needs a
   load run: not done in the dry run (pending the bench host).
5. Move the finished draft to `docs/releases/vX.Y.Z.md` (or whatever the notes become)
   and check the links: `python3 scripts/check-doc-links.py`.
6. Open the PR, wait for CI, merge. The images only exist once the tag is pushed, so
   tag right after the merge.

## 2. Rehearse the build on your machine (nothing is published)

Needs Go 1.27.5, Node 22, pnpm 11, `cyclonedx-gomod` v1.10.0 and the lockfile-pinned
cdxgen (`npm ci --ignore-scripts`). About 15 minutes cold in a clean clone. Measured
2026-12-26 (RC-098-GATE-RERUN-2, macOS arm64, Node 26 and pnpm 12, which also built the web UI):
about 80 minutes in a working tree that also held 1.4 GB of untracked files (`dist/`,
`node_modules/`, drill scratch). The CLI and server SBOMs hash the whole repository directory as a
local module (see the Makefile comment above them), about 10 minutes each at first, so keep the
tree clean or use a fresh clone.

**`deploy/trust/` holds no keys yet, so `make release` stops at `trust-keys-check` on a plain
checkout** (`docs/operations/trust-key-custody.md`), and so does the tag-time `release.yml`
(it runs `make release` with no key override). Commit the custodian's `update.pub` and
`license.pub` before the tag, or rehearse with a throwaway pair as in the native rehearsal below.

```sh
git switch --detach origin/main            # the commit you are about to tag
npm ci --ignore-scripts
go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.10.0
PATH="$PWD/node_modules/.bin:$HOME/go/bin:$PATH" make release VERSION=vX.Y.Z
```

Expect 14 binaries, 14 SBOMs, `keyorix-server_frontend_sbom.cdx.json` and `checksums.txt`:
30 files in `dist/`, 29 lines in `checksums.txt`. The "29 files" that RELEASING.md and
SECURITY.md quote is the number `checksums.txt` covers, so it **excludes `checksums.txt`
itself** (counted on this tree with `make release VERSION=v0.97.0`, 2026-11-17).
`scripts/release/check-release-numbers.sh` fails when the SBOM counts and the schema epoch
quoted in this file, SECURITY.md, ADR-073 and `docs/operator/upgrade-rollback.md` differ from the
Makefile and the code; run it before you tag.

Release notes: for every `v0.x` tag `scripts/release/release-notes.sh` starts the GitHub Release
body with the ADR-067 pre-1.0 notice (no support period declared, development tag, no Declaration
of Conformity, CE marking or signed update bundle). It does so for a hand-written
`docs/releases/vX.Y.Z.md` too, so do not paste the notice into that file.

**In a sandboxed `kclone` clone:** run `git repack -a -d` once before `make release`.
`cyclonedx-gomod` needs the clone's objects packed (found in the sandbox; the build above
was run after the repack, so the failure itself was not reproduced here). Also put `node_modules/.bin` (cdxgen) and `$HOME/go/bin` on `PATH` for the
`make` call itself (the command above does): without cdxgen the build compiles all 14
binaries, then stops at the frontend SBOM with `could not find "cdxgen"`.

**Native rehearsal (v0.98.0, macOS arm64, RELEASE-REHEARSAL-098-1).** `make release VERSION=v0.98.0`
ran end to end on a Mac with no Docker and exited 0: 30 files in `dist/`, 29 lines in
`checksums.txt`, all verified (`shasum -a 256 --check --quiet` from inside `dist/`),
`keyorix --version` printing `v0.98.0`, `check-release-numbers.sh` OK and
`binary-readback.sh sbom` OK on the server, airgap, CLI and migrate binaries (native and
cross-compiled). Versions that worked: Go 1.27.4, Node 22.24.0, pnpm 11.19.0 (the `packageManager`
pin in `web/package.json`; a newer pnpm on the Mac was not used), `cyclonedx-gomod` v1.10.0,
cdxgen 12.9.3 from `npm ci --ignore-scripts`, with `node_modules/.bin` and the `cyclonedx-gomod`
directory first on `PATH`. `deploy/trust/` holds no keys yet, so the run used a throwaway pair
from `keyorix trust keygen`, kept outside the repo, passed as
`TRUST_UPDATE_KEYS_FILE=... TRUST_LICENSE_KEYS_FILE=...`, and
`binary-readback.sh keys BINARY THAT_DIR` confirmed the binary embeds exactly those keys. The
rehearsal found one defect, fixed in `binary-readback.sh`: the CLI SBOM names the locally replaced
root module by a git pseudo version, which the readback now compares by path only. Not covered
natively (pending e2e VM): container images, cosign signing, kind.

```sh
cd dist && sha256sum --check --quiet checksums.txt && cd ..   # macOS: shasum -a 256 --check --quiet
./dist/keyorix_$(go env GOOS)_$(go env GOARCH) --version       # keyorix version vX.Y.Z
./dist/keyorix-server_$(go env GOOS)_$(go env GOARCH) --version  # version, commit, build date (commit date), go
```

**Read the claims back from the binaries** (F-17). Each SBOM's module set must equal what its
binary links, and the trust keys embedded in the binaries must equal `deploy/trust`:

```sh
scripts/release/binary-readback.sh keys dist/keyorix-server_$(go env GOOS)_$(go env GOARCH)
scripts/release/binary-readback.sh sbom dist/keyorix-server_$(go env GOOS)_$(go env GOARCH) dist/keyorix-server_$(go env GOOS)_$(go env GOARCH)_sbom.cdx.json
```

Run `sbom` once per binary that runs on the build host (cross-compiled binaries report their
modules too: `go version -m` reads any Go binary). `scripts/release/binary-readback.sh
--self-test` calibrates both comparisons against a native build.

**Verify the artifacts the way a customer does, offline, and check the trust-key fingerprints.**
`keyorix verify-release dist` hashes every file against `checksums.txt` and must print
`CHECKSUMS OK: N files match checksums.txt.`, with N the line count of `checksums.txt`; it also fails on any extra file in `dist/` (a stray directory made by
a tool counts), and without `--trusted-root` it prints `SIGNATURE NOT VERIFIED`, which is expected
for a rehearsal (no Sigstore signature exists before the tag). The embedded keys must equal the
fingerprints the custodian recorded at the key ceremony (TRUST-FP-CHECK-1, #6069): `make release`
runs `scripts/release/trust-fingerprints.sh check` and, without `TRUST_FINGERPRINTS_REF=<file>`,
prints `UNVERIFIED` and goes on. For the real release set the reference and make the gap fatal:

```sh
TRUST_FINGERPRINTS_REF=/path/to/fingerprints.ref TRUST_FINGERPRINTS_REQUIRED=1 \
  PATH="$PWD/node_modules/.bin:$HOME/go/bin:$PATH" make release VERSION=vX.Y.Z
keyorix verify-release dist
sh scripts/release/trust-fingerprints.sh check-binary dist/keyorix-server_$(go env GOOS)_$(go env GOARCH) /path/to/fingerprints.ref
```

Rehearsed 2026-12-26 with a throwaway pair: a matching reference passed, a wrong digest failed
with `refusing the release build` (`check-binary`: `refusing the build`), no reference printed
`UNVERIFIED`.

The server takes `--version` (there is no `version` subcommand). The CLI prints the
version only: commit and date are not stamped into it (by design, see the Makefile
`CLI_VERSION_LDFLAGS` comment).

**Reproducibility.** Two clones at different paths give bit-identical binaries; compare
with `diff a/dist/checksums.txt b/dist/checksums.txt`. Only `*_sbom.cdx.json` may differ
(random CycloneDX `serialNumber`, and a module hash of the replaced `../` directory for
the CLI and server SBOMs). A differing binary is a real finding.

**Signing rehearsal (no Sigstore, no Rekor).** The real signature is keyless and only
the tag-time job can make it. To rehearse verification with a throwaway key:

```sh
COSIGN_PASSWORD=x cosign generate-key-pair --output-key-prefix scratch-key
COSIGN_PASSWORD=x cosign sign-blob --yes --tlog-upload=false --key scratch-key.key \
  --output-signature checksums.txt.sig dist/checksums.txt
cosign verify-blob --key scratch-key.pub --signature checksums.txt.sig \
  --insecure-ignore-tlog=true dist/checksums.txt
```

`--tlog-upload=false` matters: without it `sign-blob --key` writes to the public Rekor log.

## 3. Tag

**Release gate first (hard step).** `scripts/release/check-release-blockers.sh` must print
`release gate: PASS`: it fails while any issue labelled `release-blocker` is open and lists
them (RELEASING.md step 4). Exit 3 or 4 (list not obtainable, no token) is a stop too.
**RC gate second (hard step).** The final tag needs a green RC gate result for the commit
it tags: `rc-gate.sh --check-result` refuses a result with a `FAIL` or `SKIP`, one made
through any test hook, and one whose recorded `checksums.txt` SHA-256 is not that of the
published candidate (`gh release download` fetches it afresh, so the check does not trust
the copy the gate itself downloaded). `vX.Y.Z-rc.N` is the candidate the result was made
for; the last `test` refuses a final tag on any other commit than the candidate's. The
gate and the sign-off steps are in [Release-candidate sign-off](#release-candidate-sign-off-hard-step).
The block is one `&&` chain, so a gate that does not pass stops it before `git tag`:

```sh
scripts/release/check-release-blockers.sh &&
  gh release download vX.Y.Z-rc.N --repo keyorixhq/keyorix --pattern checksums.txt --dir OUT/published --clobber &&
  scripts/release/rc-gate.sh --check-result OUT/rc-gate-result.tsv --checksums OUT/published/checksums.txt vX.Y.Z-rc.N &&
  git switch main && git pull &&
  test "$(git rev-parse 'vX.Y.Z-rc.N^{commit}')" = "$(git rev-parse HEAD)" &&
  git tag vX.Y.Z &&
  git push origin vX.Y.Z      # fires release.yml, docker-publish.yml
```

(Andrei only: nothing in the dry run pushed a tag.)

## 4. After the tag

Watch the three workflows under Actions (`release`, `docker-publish`, and the chart job
in `release`). Then, from an empty directory with the release assets downloaded:

```sh
V=$(mktemp -d)   # one private copy of the signed file: it is verified and used, the download is not re-read
cp checksums.txt checksums.txt.sig checksums.txt.pem "$V"/
sha256sum --check --ignore-missing "$V/checksums.txt"
cosign verify-blob \
  --certificate "$V/checksums.txt.pem" --signature "$V/checksums.txt.sig" \
  --certificate-identity 'https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$V/checksums.txt"
# the same signing run as a Sigstore bundle (a release after v0.97.0 has it; v0.97.0 has none); cosign 2.x needs --new-bundle-format
cp checksums.txt.sigstore.json "$V"/
cosign verify-blob --new-bundle-format --bundle "$V/checksums.txt.sigstore.json" \
  --certificate-identity 'https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$V/checksums.txt"
gh attestation verify keyorix-server_linux_amd64 --owner keyorixhq
cosign verify \
  --certificate-identity 'https://github.com/keyorixhq/keyorix/.github/workflows/docker-publish.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/keyorixhq/keyorix-server:X.Y.Z
helm show chart oci://ghcr.io/keyorixhq/charts/keyorix --version X.Y.Z
curl -fsSL https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh -s -- --version vX.Y.Z --require-signature && keyorix --version
```

The `cosign verify` line (images, charts) needs cosign >= 3; with cosign 2.x it prints
`no signatures found` for a good image ([guide](../operator/verifying-releases.md#tools)).
`scripts/release/verify-release.sh vX.Y.Z` runs all of this (the bundle check is
`release.signature.bundle`; `--trusted-root FILE` gives it your own Sigstore trust root) and says which tool is too old.

These are the commands SECURITY.md and RELEASING.md give users. In the dry run the
`cosign verify-blob` line was run unchanged except for two offline flags
(`--certificate-chain`, `--insecure-ignore-tlog`/`--insecure-ignore-sct`) against a
throwaway CA and a certificate carrying the release workflow's identity: it printed
`Verified OK`, failed on a modified `checksums.txt`, and failed on the
`docker-publish.yml` identity.

### Release-candidate sign-off (hard step)

- [ ] **The RC is not signed off until `scripts/release/rc-gate.sh <tag>` has run with
      cosign >= 3, ghcr.io reachable and four empty Postgres databases, its TSV is pasted
      into the release PR, and `rc-gate.sh --check-result` passes.** `<tag>` is the
      candidate, for example `v0.97.0-rc.1`; the optional second argument is the previous
      tag. The four databases are one empty database each, written as
      `postgres://user:password@host:port/db` URLs into `dsn1.txt` .. `dsn4.txt` in a
      directory named by `RC_GATE_PG_DSN_DIR` (the drills never create or drop a database;
      without the directory the PostgreSQL legs are `SKIP`, and `--check-result` refuses a
      `SKIP`). Never commit those files.

  ```sh
  RC_GATE_PG_DSN_DIR=/path/to/dsn-dir scripts/release/rc-gate.sh --dir OUT --probes /path/to/probes vX.Y.Z-rc.N PREV
  scripts/release/rc-gate.sh --check-result OUT/rc-gate-result.tsv --probes /path/to/probes vX.Y.Z-rc.N
  ```

  `--probes DIR` is not optional: it holds the probes signed at the key ceremony, one
  `<update-id>.bundle` and one `<license-id>.token` per committed key, active and standby
  (`scripts/release/binary-readback.sh`, section `probes`). Without it the `trust.probe`
  leg is `FAIL`, never `SKIP`. The run must be on `linux_amd64` with `unshare` and `ip`
  (the `airgap.server` leg runs the air-gapped server in a loopback-only network
  namespace); on any other platform that leg is `SKIP` and `--check-result` refuses a
  result made on a platform other than `linux_amd64`, so a Mac run is a rehearsal, never
  the sign-off. `--check-result` requires every one of these legs: `cosign`, `download`,
  `verify-release`, `previous.checksum`, `trust.readback`, `trust.probe`, `upgrade.sqlite`,
  `upgrade.postgres`, `backup-restore.sqlite`, `backup-restore.postgres`, `airgap.server`
  and `binaries`. `trust.readback` reads the keys back from the candidate's own binaries
  and compares them with `deploy/trust`, which holds no keys until the custodian's
  `update.pub` and `license.pub` are committed (item 3 of section 6): a build made
  before that fails `trust.readback`.

  The result file also records its own provenance: a `# hooks` line (`none` for a real
  run; otherwise every test hook that was set, with its value: `RC_GATE_ASSET_BASE`,
  `RC_GATE_API_BASE`, `RC_GATE_RELEASES_JSON`, `RC_GATE_VERIFY_SCRIPT`, `RC_GATE_DRILLS_DIR`,
  `RC_GATE_VERIFY_ARGS`, a non-default `RC_GATE_REPO`) and a `# checksums-sha256` line (the
  SHA-256 of the candidate's `checksums.txt`). `--check-result` refuses a result with any
  hook, with either line missing, or (`--checksums FILE`, as in the tag chain in step 3)
  with a recorded checksum that differs from the published file. A rehearsal run through
  a local asset directory is therefore never eligible for sign-off.

  The first command writes `OUT/rc-gate-result.tsv` (one line per leg: `upgrade.sqlite`,
  `upgrade.postgres`, `backup-restore.sqlite`, `backup-restore.postgres`, plus the
  `download`, `verify-release` and `previous.checksum` steps); paste that file into the release PR. The
  second exits 0 only when the TSV names every leg with no `FAIL` and no `SKIP`;
  `--allow-skip` tolerates a `SKIP` and is not enough for sign-off. A TSV carrying
  `# cli-override` (`--cli-bin`) is refused too.

## 5. What a local rehearsal cannot show (pending e2e VM or the real tag)

- Container images (`keyorix-server`, `-airgap`, `keyorix-web`, `keyorix-operator`,
  k8s-sync): need Docker. CI's `release-dry-run` builds them without pushing.
- Keyless signing, SLSA attestations, the GHCR chart push and `install.sh` against the
  real release: tag-time.
- Helm install on a cluster, multi-replica rollout and the container and kind variants of
  the upgrade drill: pending e2e VM. The native upgrade drill from PREV
  (`scripts/drills/upgrade.sh`, SQLite and PostgreSQL) runs on a laptop; its last
  recorded run is v0.97.0 to main in `docs/operator/drill-upgrade.md`. The SQLite
  rollback leg (`upgrade.sqlite` in the RC gate) was red with PREV v0.97.0 because the
  v0.97.0 binary refuses the in-place `--overwrite-existing` restore the script used
  ([#5237](https://github.com/keyorixhq/keyorix/issues/5237)); #5247 fixed the drill,
  which now expects that refusal and restores into a fresh data directory instead. Run
  on 2026-12-08 against `origin/main` (`5cb31c93a`) with PREV v0.97.0 (built from the
  tag, `2695b6f52`), natively on one Mac, `scripts/drills/upgrade.sh` on SQLite ended
  `UPGRADE DRILL PASSED`. The `upgrade.sqlite` leg therefore needs no special reading
  for PREV v0.97.0; a red there is a real failure. Other PREV values were not run.
- linux/arm (armv7) and linux/arm64 *running*: only compile-checked (`scripts/edge/cross-build.sh`).
- `keyorix-operator` has no version stamp and no SBOM, and is not in `make release`
  (it ships only as an image built by `docker-publish.yml`).

## 6. What the tag still needs that no native session can prove

One list of the things a release tag depends on that a laptop or sandbox session cannot
show. Each row names the script or file that checks it; `manual` means nothing checks it
and a person has to do it and write the result into the release PR. Tick every row at the
tag, not before: a result recorded against `main` or an older tag does not count. The
rows were collected from RC-098-GATE-RERUN-2 (verdict NO-GO for v0.98.0-rc.1) and
PILOT-PACK-VERIFY-1.

| # | The tag needs | Checked by | How |
|---|---|---|---|
| 1 | Every `[main only]` claim of the customer pilot pack is true at the tag. The pack marks claims that hold on `main` but not on the last release; at the tag each one is either confirmed and the marker dropped, or the claim is cut. PILOT-PACK-VERIFY-1 found 13 such rows, 2 of them false and 2 partly true, so the re-check is not a formality. | nothing: the pack is not in this repository | manual |
| 2 | The Compose restore into **wiped volumes** (SELF_HOSTING.md section 5) passes on the e2e VM against the tag's server image and CLI, on PostgreSQL 15 and 16. The last run is 2026-12-22 on `main` at `f29b6c1e0b`. | the drill record in [pg-pilot-proof.md](../operations/pg-pilot-proof.md) section 6.1a (steps and expected output); no script drives it | manual, pending e2e VM |
| 3 | `deploy/trust/` holds `update.pub` and `license.pub` before `make release`. Today the directory holds only `README.md`, so `make release` stops at `trust-keys-check`. Custody and generation: [trust-key-custody.md](../operations/trust-key-custody.md). | `make trust-keys-check` runs `scripts/release/trust-keys.sh` (fails closed); `make trust-fingerprints-check` runs `scripts/release/trust-fingerprints.sh` against the out-of-band reference copy | script |
| 4 | The release carries `checksums.txt.sigstore.json` among its assets (R2.2 SIGBUNDLE). `release.yml` signs it; v0.97.0 predates the step, so a verifier asked to use the bundle on that tag finds none. | before the tag: `scripts/release/release_workflows_test.go` (the workflow signs the bundle and `verify-release.sh` knows the name). After the tag: list the published assets, `gh release view vX.Y.Z --json assets -q '.assets[].name'`, and look for the name; no script does that | script before the tag, manual after |
| 5 | The release blockers are closed and the numbers the release docs quote equal the code. | `scripts/release/check-release-blockers.sh` (no open `release-blocker` issue) and `scripts/release/check-release-numbers.sh` (schema epoch and SBOM counts), both exit 0 | script |
