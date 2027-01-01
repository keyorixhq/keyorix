# Security documentation

Keyorix is a self-hosted secrets manager: encryption at rest, authentication
(sessions, PAT, machine identities, OIDC, SAML SSO, TOTP MFA, WebAuthn/passkeys as a server API only, off by default),
scoped RBAC, and a tamper-evident audit trail, deployed entirely inside your own
infrastructure. This page is the index into the security documentation. For what
is implemented and how, follow the links below; this page is deliberately short.

## Reporting a vulnerability

The vulnerability disclosure policy is maintained in one place:
**[`/SECURITY.md`](../SECURITY.md)**. It covers the reporting channel, response
targets, remediation timelines, scope, safe harbour, supported versions, and how
advisories and patch releases are announced. Nothing on this page overrides it.

Do not open a public GitHub issue for a suspected vulnerability.

## Verifying a release

Checking `checksums.txt`, its keyless cosign signature, the SBOMs and the SLSA
build provenance of a downloaded release is documented in one place, with the
exact commands: **[`/SECURITY.md` → Verifying a Release](../SECURITY.md#verifying-a-release)**.
Download `checksums.txt.sig` and `checksums.txt.pem` next to `checksums.txt`. A release
after v0.97.0 also publishes `checksums.txt.sigstore.json` (33 assets; v0.97.0 has 32 and
no bundle): download it too. It is the Sigstore bundle of the same signature and carries
the Rekor proof; step 1 of
[operator/verifying-releases.md](operator/verifying-releases.md#the-same-checks-by-hand)
has the `cosign verify-blob --new-bundle-format --bundle` command for it. For v0.97.0
and earlier the `.sig`/`.pem` pair is the only signature. Use
cosign 3 or newer for images and charts. To pin the exact tag instead of any
`release.yml` run, and for the full step-by-step including the SBOMs, charts and the
`verify-release.sh` script, use
[operator/verifying-releases.md](operator/verifying-releases.md).

**Air-gapped hosts: a release after v0.97.0 can be checked offline, v0.97.0 and earlier
cannot.** With the `checksums.txt.sigstore.json` bundle, `keyorix verify-release` with
`--trusted-root` and `--tag` verifies the signature of `checksums.txt` with no network; the
trusted root is a file you copy from a connected host
([operator/verifying-releases.md](operator/verifying-releases.md#signature-offline)).
Add `--require-signature` in a script: a run without `--trusted-root` then fails (exit 2)
instead of checking checksums only and exiting 0.
For v0.97.0 and earlier, which have no bundle, the cosign check of the `.sig`/`.pem` pair
needs the network: the signature is
verified against Sigstore's transparency log. Verify on a
connected host, carry `checksums.txt` and the files across, and check the files with
`sha256sum -c` inside; what that does and does not prove is in
[operator/verifying-releases.md](operator/verifying-releases.md#air-gapped-or-mirrored-registries).
The recorded offline run is [operations/airgap-proof.md](operations/airgap-proof.md).

## Security documentation

| Document | Covers |
|---|---|
| [`security/threat-model.md`](security/threat-model.md) | Assets, trust boundaries, STRIDE analysis, and stated residual risks — including open items, not only mitigated ones. |
| [`security/architecture.md`](security/architecture.md) | How encryption, authentication, authorization, transport, process hardening, and air-gap operation actually work, with citations. |
| [`security/hardening-guide.md`](security/hardening-guide.md) | A production configuration checklist with the exact config keys, verified against `internal/config`. |
| [`security/testing.md`](security/testing.md) | CI gates, the fuzzing program, differential/property testing, and the machine-checked coverage ledgers. |
| [`security/incident-response-plan.md`](security/incident-response-plan.md) | Roles, severity scale, first-hour checklist, notification, evidence preservation, and secrets-platform cases. |
| [`security/cra-reporting-process.md`](security/cra-reporting-process.md) | EU Cyber Resilience Act reporting procedure for actively exploited vulnerabilities and severe incidents: clocks (24 h, 72 h, 14 days or one month), roles, reportability test, timeline and report templates, evidence list. Draft; decisions and unverified statements are marked. |
| [`security/tabletop-1.md`](security/tabletop-1.md) | The first incident-response tabletop exercise: scenario script, injects, and outcomes table. |
| [`operations/incident-response.md`](operations/incident-response.md) | Vendor-side incident response (reported vulnerability, compromised release or signing key, compromised CI or account, data-affecting defect), signing-key rotation, and notification clocks with citations. Vendor's working position, no legal review; the few open decisions are listed in its last section. |
| [`operations/incident-tabletop-1.md`](operations/incident-tabletop-1.md) | Vendor tabletop script (a published binary trusts the wrong update key): injects, decision points and a blank record. Not yet held. |
| [`security/security-txt.md`](security/security-txt.md) | Source, hosting and renewal of the RFC 9116 `security.txt`. |
| [`compliance/README.md`](compliance/README.md) | Regulatory control mappings (NIS2, DORA, ISO 27001, ENS, SOC 2) built on top of the above. |
| [`compliance/SECURITY-FAQ.md`](compliance/SECURITY-FAQ.md) | The questions a buyer's security team typically asks during a vendor review. |
| [`compliance/SECURITY-VERIFICATION.md`](compliance/SECURITY-VERIFICATION.md) | The security audits performed to date, issues found and fixed, and the standing CI gates. |
| [`compliance/AUDIT-LOG-PROVISIONS.md`](compliance/AUDIT-LOG-PROVISIONS.md) / [`compliance/OFFLINE-AUDIT-VERIFICATION.md`](compliance/OFFLINE-AUDIT-VERIFICATION.md) | What's logged, how, and how to independently verify the audit tamper-evidence chain without trusting the running server. |

## Host swap control

Decrypted secret material lives in process memory, and the kernel may write that memory to
swap. The server does not lock its memory (`mlockall` was removed: it could not protect a
garbage-collected heap, whose copies the runtime moves to unlocked pages, and it pinned memory
that never shrank; [ADR-100](adr-100-mlockall-removal-deployment-swap-control.md)). The control is
the host's: on a systemd install, run the server on a host with swap off or with encrypted swap.

- **Swap off (preferred).** `swapoff -a`, then remove or comment out every swap line in
  `/etc/fstab` and mask any swap unit listed by `systemctl list-units --type=swap`, so the next
  boot does not turn it back on. Hibernation writes memory to swap too: keep it disabled.
- **Encrypted swap**, when the host needs swap. Back it with a dm-crypt device keyed from
  `/dev/urandom` at every boot (an `/etc/crypttab` line with the `swap` option, and the mapped
  device as the swap entry in `/etc/fstab`), so the key never exists on disk and old contents
  are unreadable after a reboot. Swap on a plain partition or file is not acceptable.
- **Check.** `swapon --show` prints nothing when swap is off. With encrypted swap it lists
  only a `/dev/mapper/...` device (`cryptsetup status <name>` shows the cipher), never a raw
  partition or a swap file.

Kubernetes: the nodes run without swap by default, and the chart's default resources keep the pod
out of the classes that may swap ([`deploy/helm/keyorix/README.md`](../deploy/helm/keyorix/README.md)).
The checklist entry is [hardening guide §7](security/hardening-guide.md#7-process-and-host-hardening).

## Repository-level protections

GitHub-native secret scanning and push protection, Dependabot security
updates, and private vulnerability reporting are all enabled on this
repository. Branch protection is a GitHub ruleset requiring status-check
contexts (static analysis, `govulncheck`, fuzz coverage, license compliance,
DCO, and more — see [`security/testing.md`](security/testing.md) and
[`security/SDLC.md`](security/SDLC.md) for the full ruleset detail), merged
only through a merge queue; force-pushing or deleting `main` is
blocked outright. **Correction (2026-10-05):** this previously said "no
bypass, including for maintainers" — the live ruleset carried a standing
`OrganizationAdmin`/`always` bypass actor, which was real, not a
hypothetical. Resolved the same day: kept as a deliberate, narrowed
break-glass path (`bypass_mode: pull_request`, visible on the PR) rather
than removed — see `security/SDLC.md` for the full detail.
