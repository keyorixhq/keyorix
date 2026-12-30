# Air-gapped install proof (v0.97.0)

Session AIRGAP-INSTALL-PROOF-1, run 2026-12-01 on the e2e VM. This page records what was run, what
it showed, and what was not proven. The full command-by-command record is
[airgap-proof-transcript.txt](airgap-proof-transcript.txt) (1,174 lines; the TOTP secrets and
recovery codes of the throwaway instances are replaced by `<redacted-...>`).

## Verdict

| Claim | Result |
|---|---|
| The published v0.97.0 air-gapped server and CLI install, start, log in, enrol MFA, store and read a secret and verify the audit chain with **no network**, on SQLite and on PostgreSQL 17 over TLS (`verify-full`) | **Proven** |
| The server and the CLI **try to dial out** during that (DNS, connect, update check, license server, telemetry) | **No attempt seen**: 0 connection attempts in ~7 minutes of runtime, 3 witnesses (below) |
| ADR-064 update bundles: `bundle verify` and `bundle import` verify offline, are fail-closed, refuse a downgrade, an untrusted key and a tampered component | **Proven, but only with a build that embeds a test key** (see the first finding) |
| ADR-065 offline license: `install`, `status`, the `airgap_updates` gate on `import`, fail-safe on expiry | **Proven, same condition** |
| A **published release** can verify a bundle or a license | **No.** The v0.97.0 binaries embed no update or license key: `bundle verify` fails with `no trusted keys configured for purpose` and `license install` refuses every token |

So the install half of "air-gapped install proven" holds for the release as published. The
update-bundle and offline-license half holds for the mechanism (same source, throwaway keys) but
not yet for a release a customer can download: that needs the product fixes in "Open product
defects".

## What was run

- **Host:** e2e VM `keyorix-e2e`, Debian 13, kernel 6.12.118, user `e2e` (uid 1000), no root used
  on the air-gapped side. Shared firewall, routes and interfaces were not touched.
- **Release:** `v0.97.0`, commit `2695b6f52e0d4e1659ccf7c870ce842a197926d7`. Docs read and followed:
  `main` at `95085b82b`.
- **Published binaries used** (sha256 from the signed `checksums.txt`):
  `keyorix-server-airgap_linux_amd64` `d1d050a44dc72c9e07ac1400ee1cfc2c72fd05db410966ca480d7a5ceaa7a47a`,
  `keyorix_linux_amd64` `ea53b5888d46eff137b1e4604bcc961d261a4df33270b38dcc3960f3c721d896`.
- **Test-keyed binaries:** the same tag rebuilt with Go 1.27.2 and `-tags noaws,noazure,nogcp`, with
  throwaway ed25519 public keys passed as `-X github.com/keyorixhq/keyorix/pkg/trust.updateKeysB64` and
  `...licenseKeysB64` (CLI and server). Used only for the bundle and license steps and for one more
  install; everything else ran with the published binaries.
- **Tools on the connected side:** cosign 3.0.6, PostgreSQL 17.12 `.deb` files unpacked (not installed),
  `scripts/airgap-proof/*`.

## Isolation

Everything on the air-gapped side ran inside `unshare -Urnm` (user + network + mount namespace) made by
`scripts/airgap-proof/ns.sh up`: loopback only, no route, no root, no firewall rule. Before anything
else `ns.sh prove` ran DNS, ping and curl against external hosts:

```
PROBE dns getent hosts github.com: failed as required (exit 2)
PROBE dns getent hosts one.one.one.one: failed as required (exit 2)
PROBE ping -c1 -W2 1.1.1.1: failed as required: ping: connect: Network is unreachable
PROBE ping -c1 -W2 8.8.8.8: failed as required: ping: connect: Network is unreachable
PROBE curl https://github.com: failed as required: curl: (6) Could not resolve host: github.com
PROBE curl http://1.1.1.1: failed as required: curl: (7) Failed to connect to 1.1.1.1 port 80
PROBE curl -6 http://[2606:4700:4700::1111]: failed as required: curl: (7) Failed to connect
ISOLATION PROOF OK: every external probe failed
```

**A plain network namespace is not enough for DNS.** The first attempt (`unshare -Urn`) let
`getent hosts github.com` **succeed** inside the namespace: this VM's `nsswitch.conf` uses
`systemd-resolved` through a unix socket (`/run/systemd/resolve/io.systemd.Resolve`), a file and not a
network object, so the host's resolver answered. `ns.sh` therefore also unshares the mount namespace and
hides that socket (a tmpfs over `/run/systemd/resolve`, `hosts: files myhostname dns`), after which the
lookup goes to `127.0.0.53` on the namespace's own loopback and fails. Anyone repeating this on a
systemd-resolved host needs the same step; the probe is what caught it.

## Dial-out witnesses

A dial attempt is a finding, so three independent witnesses ran for the whole session:

1. **`Ip.OutNoRoutes` / `Ip6.OutNoRoutes`** in the namespace's own `/proc/net/snmp[6]`: a `connect()` or
   `sendto()` to a non-loopback address finds no route and counts. The deliberate probes moved it from
   0/0 to 3/1, which shows it works. After the installs, the server runs, the bundle and license steps and the
   PostgreSQL backup it was **still 3/1**: not one dial attempt by Keyorix.
2. **`lo.pcap`** (tcpdump on loopback, 18,524 packets): **0** packets that are not loopback-to-loopback
   (100 are `::1` loopback: `curl https://localhost:8080` tries `::1` first and the server listens on
   `127.0.0.1` only). 12 DNS packets, **all from the deliberate probes**; the last one is at 15:58:53,
   before the run started at 15:59:08.
3. **`ss -tunap`**: only `127.0.0.1:8080` / `8081` (server), `127.0.0.1:5432` (PostgreSQL); no other socket.

Limit: the window is about 7 minutes of runtime. A job on a schedule longer than that (the 24-hour
reminder and digest schedulers, for example) was not observed firing. `strace` is not installed on the VM,
so the witnesses are network-level, not syscall-level.

## Procedure and results

Connected side (`scripts/airgap-proof/prepare-connected.sh --with-postgres`; the docs it follows are
[operator/verifying-releases.md](../operator/verifying-releases.md) and `/SECURITY.md`):

| Step | Result |
|---|---|
| Download the 29 assets of v0.97.0 plus `checksums.txt`, `.sig`, `.pem` | all present |
| `cosign verify-blob` of `checksums.txt` with the exact-tag `--certificate-identity` (`.../release.yml@refs/tags/<tag>`), the form `scripts/release/verify-release.sh`, verifying-releases.md and `SECURITY.md` use; use it, not a `--certificate-identity-regexp` pattern. The run also tried the regexp form `SECURITY.md` carried then | `Verified OK` both |
| `sha256sum -c checksums.txt` | 29 of 29 `OK` |
| Build test-keyed `keyorix` and `keyorix-server-airgap` from the tag | built by hand with the `-X` flags (the release Makefile path did not embed keys then; product defects 1 to 3 below, now closed) |
| Build bundles (`airgapkit bundle-build`): good `v0.97.1` (min-upgrade-from v0.97.0), older `v0.96.0`, signed by an unembedded key, one with a component byte flipped | built |
| Issue licenses (`airgapkit license-issue`): good (`airgap_updates`, 90 d), no feature, expired (-60 d), unembedded key, one character changed | built |
| Copy everything into a new directory; `SHA256SUMS` inside | 3,547 files (29 release assets, PostgreSQL files, docs), `SHA256SUMS` checked intact on the other side |

Air-gapped side, in the namespace (`ns.sh exec ...`):

| # | Step (command) | Result |
|---|---|---|
| 1 | `sha256sum -c SHA256SUMS`; `sha256sum -c --ignore-missing checksums.txt` | intact; both binaries `OK` |
| 2 | `verify-release.sh v0.97.0 --assets-dir release --offline --no-cosign --skip-images --skip-charts` | 7 PASS, 0 FAIL, 7 SKIP, exit 2 `INCOMPLETE` as [documented](../operator/verifying-releases.md#air-gapped-or-mirrored-registries) (no cosign, no GitHub API, no registry) |
| 3 | INSTALL-WITH-AI.md "Without an assistant": `offline-install.sh setup --bin-dir kx-bin --admin-email ...` (published binaries, SQLite) | system init, encryption init, migrate, `admin validate --posture`: `No deviations found.`, server `healthy`, `keyorix system init` OK |
| 4 | operator step: `keyorix login`, `mfa enroll`, `mfa activate` (TOTP from `totp.py`), `finish`, `recovery-key rotate`, `finish` | MFA enabled, `No deviations found.`, server restarted `healthy` |
| 5 | `keyorix secret create --name airgap-proof --from-file secret.txt`; `secret get --show-value` | value read back (`Total Reads: 1`) |
| 6 | `keyorix-server admin verify-audit` (server stopped) | `Verdict: VALID`, 20 chained events |
| 7 | published `keyorix bundle verify good-v0.97.1.tar.gz --installed-version v0.97.0` | **refused (fail-closed): no trusted keys configured for purpose** |
| 8 | published `keyorix license status --license good.lic`; `license install` | `state: invalid`, baseline; `install` refuses (exit 1) |
| 9 | second full install of steps 3 and 4 with the **test-keyed** binaries | same results |
| 10 | `license status` on good / no-feature / expired / unembedded-key / tampered tokens | `active`+`airgap_updates` / `active`+`other_feature` / `expired`, baseline / `invalid`, baseline / `invalid`, baseline; every exit code 0 (fail-safe) |
| 11 | `bundle verify` (installed v0.97.0): good | `Bundle verified`, key `update-airgap-proof` (trusted, embedded), 3 components, all digests match |
| 12 | same: older `v0.96.0` / unembedded key / tampered component / no `--installed-version` / equal version | `not an upgrade over the installed version` / `no trusted key for key-id` / `component digest mismatch: checksums.txt` / `--installed-version is required` / `not an upgrade` (all exit 1 or 2) |
| 13 | `bundle import` with no license, `other_feature`, expired, unembedded-key and tampered license | all refused: `a commercial feature ("airgap_updates") and requires a valid license` (recorded wording; an in-date license without the feature now names it, see defect 5); nothing staged |
| 14 | `license install good.lic --dest install/license.token` | stored `0600`, `state: active` |
| 15 | `bundle import good... --dest stage-c --license license.token --server-variant standard --installed-version v0.97.0` | **first run failed**, see defect 4 (closed); after `mkdir ~/.keyorix`: `Imported v0.97.1 -- staged 3 verified components`; staged file hashes equal the originals' |
| 16 | `bundle import` older / unembedded-key / tampered into the imported dest | all refused (`not an upgrade over the installed version v0.97.1`, `no trusted key`, `digest mismatch`); the imported files unchanged |
| 17 | server with `license.path` set to the good token; `GET /api/v1/license/status` | log `License: Airgap Proof Ltd (air-gap) — state active`; endpoint `state: active`, `features: ["airgap_updates"]` |
| 18 | server with `license.path` set to the expired token; secret read; `keyorix audit verify` | log `community baseline (state expired)`; endpoint `state: expired, grants: false`; the secret still reads; `Audit chain: VALID` (fail-safe: no denial) |
| 19 | PostgreSQL 17 (TLS, throwaway CA) from unpacked `.deb`s via `pg-local.sh`; `offline-install.sh setup --postgres-dsn "...sslmode=verify-full sslrootcert=..."`, published binaries, port 8081 | `admin init --storage-type postgres` exists in v0.97.0, `No deviations found.`, `database TLS: ... verify-full -- encrypted`, `healthy` |
| 20 | PostgreSQL: MFA, secret create and get, `keyorix audit verify`, `admin backup` beside the live server | value read back; `Audit chain: VALID`; backup 80 tables, 2 key files |

Not run on PostgreSQL: bundle and license steps (they do not touch the database; the license is read by
the server from a file at start).

## Network assumptions in the docs

Where a document assumes a network, from reading them and from running the air-gapped parts:

| Where | Assumes | Air-gapped consequence |
|---|---|---|
| INSTALL-WITH-AI.md steps 1 to 15 | `git clone` github.com, `make build` (Go module download), `curl` the release assets | The numbered steps cannot run on the host. The "Without an assistant" checklist can, and was run. AIRGAP_RUNBOOK now points there |
| INSTALL-WITH-AI.md "Release variant" | downloads `keyorix-server_linux_amd64` (the **non**-air-gapped build, which links the cloud SDKs) | Take `keyorix-server-airgap_linux_amd64`, as the checklist and AIRGAP_RUNBOOK say |
| `offline-install.sh` | none (`curl` only to `https://localhost`) | None. It is a repository file, not a release asset (now stated) |
| `/SECURITY.md` and `docs/operator/verifying-releases.md`, cosign steps | Sigstore Rekor and TUF over the network | Run on a connected host; inside, only the checksums, as the air-gapped section says (re-confirmed: step 2 above) |
| `gh attestation verify`, `verify-release.sh` workflow-run checks | api.github.com | Skipped with `--offline` |
| docs/SELF_HOSTING.md, `docker compose up`/`pull` | ghcr.io, Docker Hub (`postgres`, `caddy`) | Compose is not an air-gapped path (now stated; no `docker save`/`load` runbook exists) |
| docs/operations/pilot-install.md step 0 and 4 | ports 80/443 from the internet for ACME; `docker manifest inspect ghcr.io` | The page itself lists air-gapped hosts as not on this path |
| `server.http.tls.auto_cert: true` (ACME) | Let's Encrypt | Refused at start-up by the air-gapped build (AIRGAP_RUNBOOK); not tried here |
| Update check, license server, telemetry | none exist | No dial attempt seen (witnesses above); ADR-062 and ADR-065 say none by design |
| Swagger UI and web UI | none | Vendored into the binary (AIRGAP_RUNBOOK); a browser was not run here |

## Findings

**Doc and script defects fixed in this PR (one commit each):**

1. `docs/SECURITY.md`: pointed at a verification that uses a regexp identity, never said the `.sig`/`.pem`
   files are needed, and never said the check needs the network. Added the exact-tag pointer and an
   air-gapped paragraph.
2. `docs/AIRGAP_RUNBOOK.md` sent the reader to INSTALL-WITH-AI.md, whose first step is `git clone`/`curl`; now
   to the offline checklist, and says `offline-install.sh` is not a release asset.
3. `INSTALL-WITH-AI.md` offline checklist: same missing source for `offline-install.sh`, and that the
   checksum check runs in the directory of the files.
4. `docs/operations/postgres-single-binary.md` said no release has `admin init --storage-type postgres`; v0.97.0
   has it. Recorded the run.
5. ADR-064, ADR-065: name `bundle build` / `license issue`, which no shipped binary has. Added
   `scripts/airgap-proof/airgapkit` as the stand-in and said what ships.
6. `docs/SELF_HOSTING.md` lists only Docker as a prerequisite while the quick start needs github.com, three image
   pulls and, with TLS, ACME.

**Product defects found by the proof:**

1. **Closed (#4889): the release embedded no update or license key.** `make` now reads the public keys from
   `update.pub` and `license.pub` in `deploy/trust/`, and `make release` (what `release.yml` runs) stops,
   naming the file, while either is missing, empty or malformed. The one release step is: commit the public halves,
   tag ([trust-key-custody.md](trust-key-custody.md)). Until a release is tagged with them, published binaries still
   trust no key ([caveat](../security/embedded-keys-caveat.md)). Tests: `scripts/release/trustembed`
   (`TestReleaseBuildEmbedsCommittedKeyFiles`, `TestTrustKeysCheck`).
2. **Closed (#4890): the shipped CLI would have trusted no key even with keys set.** `CLI_LDFLAGS` and
   `CLI_RELEASE_LDFLAGS` now carry the `pkg/trust` `-X` flags; guard `TestMakefileCLILdflagsCarryTrustKeys`.
3. **Closed (#4891): `keyorix trust keygen` printed the wrong linker flag** (the internal/trust package path instead of `pkg/trust`).
4. **Closed by the AIRGAP-TAILS-DEC-1 PR (#4892): the first `bundle import` on a clean account failed after staging.**
   `pkg/bundleverify/install_state.go` writes its install-state record under `$XDG_CONFIG_HOME/keyorix/bundle-installs`
   or `~/.keyorix/bundle-installs`, and `mkdirAllNoSymlink(base, base)` did not create the missing parent: `Error:
   import failed ... create external install-state directory: mkdir ~/.keyorix/bundle-installs: no such file or
   directory`. It also never looked at the parent, so a symlinked `~/.keyorix` was written through. Now the parent chain
   is created (0700), a symlink at the parent or the directory is refused, and `KEYORIX_BUNDLE_STATE_DIR` (and `-` to
   turn the record off) is documented in [AIRGAP_RUNBOOK.md](../AIRGAP_RUNBOOK.md#importing-an-update-bundle-the-install-state-record).
   Tests: `TestExtract_CleanAccount_CreatesInstallStateParentChain`, `TestExtract_CleanAccount_SymlinkedParentStillRefused`.
5. **Closed by the same PR (#4893): `bundle import` said "nothing staged on a verify failure" but left the verified
   components that preceded the bad one.** A bundle with a valid manifest signature and a flipped byte in `checksums.txt`
   (last in path order) had staged `bin/keyorix-server-airgap_linux_amd64` and `bin/keyorix_linux_amd64` into the empty
   destination before refusing, with no version marker. Each staged file had passed its digest (ADR-064 held), but the
   message and an operator's expectation of an empty destination did not. Now components are written to a private stage
   directory inside `--dest` and moved into place only after every component, the archive tail and the signature verified;
   a refusal leaves `--dest` as it was (files and marker of an earlier import included). The integrity checks and their
   order are unchanged. The same PR makes the refusal for an in-date license that lacks the feature name it
   (`the license in use (state: active) does not grant the "airgap_updates" feature; it grants only other_feature`)
   instead of `requires a valid license (current state: active)`; the wording for no, invalid and expired licenses is
   unchanged. Tests: `TestExtract_BadLastComponent_LeavesDestEmpty`, `TestExtract_BadLastComponent_LeavesEarlierImportUntouched`,
   `TestExtract_DamagedTail_LeavesDestEmpty`, `TestFeatureRefusal_ActiveLicenseWithoutFeatureNamesIt`.
   Not re-run on the proof host: the proof's own steps 13, 15 and 16 above were recorded before this change; the
   container and namespace checks stay "pending e2e VM".

Product defects 1 to 5 are closed. Test-harness findings #4894
(unverified file names read from `checksums.txt`, unpinned cosign, TOTP secret and recovery codes in the transcript,
`airgapkit` key parser, `sh -c` string splicing) are closed in `scripts/airgap-proof/`; `selftest.sh` there checks the
name filter against a hostile `checksums.txt` and the redaction against a sample transcript.

## Not proven

- **The published container images, the Helm chart and the Kubernetes operator.** No image was pulled or
  loaded; the Compose path is not air-gapped by design.
- **cosign verification of images and charts, and of `checksums.txt` without the network.** It needs
  Rekor; the release publishes no Sigstore bundle (RC-ARTIFACTS-1 gap 1). Done on the connected host
  only.
- **Other operating systems and CPU architectures:** only linux/amd64 on Debian 13 was run. macOS, arm64 and
  other distributions were not.
- **A release-signed bundle:** the bundles are signed with throwaway keys; the production update key does
  not exist in any binary (open defect 1). Bundle contents were the v0.97.0 binaries under the test
  version `v0.97.1`, not a real next release.
- **Load of staged images into a registry, `helm upgrade`:** operator steps by design (ADR-064).
- **Long-period schedulers, ACME refusal at start-up, the web UI in a browser,** and syscall-level
  dial-out tracing (`strace` is not installed on the VM).
- **A restore into a fresh database** (covered by the AIRGAP_RUNBOOK drill on v0.96.2, not repeated here).

## Reproduce

On a connected Linux host with Go, `curl`, `git`, `python3`, `openssl`, `apt-get` and `dpkg-deb`, from a
checkout of this repository (`ns.sh` also needs `unshare`, `nsenter`, `tcpdump`, `ip`, `ss`):

```sh
export AIRGAP_W=$HOME/work/airgap-proof; W=$AIRGAP_W
mkdir -p $W/tools && cp scripts/airgap-proof/*.sh $W/ && cp scripts/airgap-proof/totp.py $W/tools/
cp -r scripts/airgap-proof/airgapkit $W/
cd $W && ./prepare-connected.sh --with-postgres --docs-from /path/to/a/keyorix/checkout   # writes $W/carry
cp -a carry airgap-host && mkdir airgap-host/home airgap-host/kx-bin
cp airgap-host/release/keyorix-server-airgap_linux_amd64 airgap-host/kx-bin/keyorix-server
cp airgap-host/release/keyorix_linux_amd64 airgap-host/kx-bin/keyorix && chmod +x airgap-host/kx-bin/*
./ns.sh up && ./ns.sh prove                    # must end ISOLATION PROOF OK
./install-flow.sh --dir $W/airgap-host/install-sqlite --bin-dir $W/airgap-host/kx-bin
./ns.sh counters done; ./ns.sh down            # Ip.OutNoRoutes must equal its value after `prove`
```

The exact commands of this run, in order, are in the transcript.
