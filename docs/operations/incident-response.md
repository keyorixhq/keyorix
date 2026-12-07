# Incident response for Keyorix as a vendor

**Status: draft for Andrei's decision. Not adopted.** Anything only Andrei can decide is
marked `[VENDOR TO CONFIRM: ...]`; until it is confirmed, do not quote it to a customer,
a reporter or a regulator. **This page is not legal advice.** The notification section
cites primary texts, but whether a duty applies to Keyorix is for counsel.

Exercise: [`incident-tabletop-1.md`](incident-tabletop-1.md) (not yet held).

## 0. How this page relates to the existing plan

[`../security/incident-response-plan.md`](../security/incident-response-plan.md) is the
existing draft plan (roles, first-hour checklist, evidence preservation, communication,
the platform cases 8.1 to 8.4). This page does not replace it and does not repeat its
checklists. It adds what that plan lacks for a vendor of self-hosted software:

- the four vendor-side scenarios, each with containment, the decision to withdraw or
  supersede a release, and the advisory path (section 5);
- signing-key compromise and rotation for the update and licence keys, including what
  the code can and cannot do today (section 6);
- notification clocks checked against the official texts (section 8).

Where the two pages overlap, the plan's checklists apply and this page's scenario
numbering is the index. The severity names below are the plan's SEV1 to SEV4. Where this
page and [`/SECURITY.md`](../../SECURITY.md) differ on a public commitment, `SECURITY.md`
is canonical.

## 1. Scope

In scope (vendor-side, incidents in what Keyorix builds, publishes and runs):

| Id | Scenario |
|---|---|
| A | A reported vulnerability in a release |
| B | A compromised release, or a compromised or wrong signing/trust key |
| C | A compromised CI pipeline or maintainer account |
| D | A defect in a release that affects customers' data |

Out of scope: operating a customer's own deployment. Keyorix is self-hosted with no
telemetry and no phone-home, so there is no vendor access to a customer's instance,
secrets or audit log. Customer-side cases (lost admin, audit-chain break, key rotation,
restore, upgrade rollback) are in [`../operator/`](../operator/) (for example
[`audit-chain-break-runbook.md`](../operator/audit-chain-break-runbook.md),
[`key-rotation-runbook.md`](../operator/key-rotation-runbook.md),
[`upgrade-rollback.md`](../operator/upgrade-rollback.md)). The vendor's part there is
support, and a vulnerability response (scenario A) if the root cause is a Keyorix defect.

## 2. Severity

Use the plan's scale (SEV1 to SEV4, section 2 of the plan) and over-call first. Mapping
for the four scenarios:

| Sev | A: vulnerability | B: release or key | C: CI or account | D: data-affecting defect |
|---|---|---|---|---|
| SEV1 | Exploited now, or remote unauthenticated access to secrets or the auth boundary | Malicious artifact published; signing or trust key known compromised | Publishing credential used by someone else | Defect is corrupting or exposing stored data in released versions |
| SEV2 | High severity, workaround exists, no known exploitation | Trust key custody cannot be proven (see tabletop 1); signature or attestation fails with no cause found | Credential leaked, no sign of use; one maintainer account compromised | Defect can lose or corrupt data under a defined condition; fix or workaround known |
| SEV3 | Valid report, no known exploitation | Wrong embedded key with proven safe custody | Suspicious activity on an account, no misuse | Data-affecting defect on a rare path |
| SEV4 | Invalid or out of scope | Near miss | Near miss | Cosmetic or near miss |

A SEV level is about the incident. The remediation commitments in `SECURITY.md` apply to
the vulnerability behind it regardless of the incident level.

## 3. Roles (hats)

The company is one person today. Roles are hats, worn by whoever is available; a backup
slot is named but not invented.

| Hat | Does | Holder | Backup |
|---|---|---|---|
| Incident commander | Declares, sets severity, decides, keeps the clock | Andrei | `[VENDOR TO CONFIRM: named backup. Proposed: none named; the record says "single-person incident" and rule 3 applies]` |
| Technical lead | Contain, investigate, fix, preserve evidence | Andrei | `[VENDOR TO CONFIRM: named backup. Proposed: none named; as for the incident commander]` |
| Communications | Drafts messages to customers, reporters and regulators | Andrei | `[VENDOR TO CONFIRM: named backup. Proposed: none named; counsel reviews the wording of anything sent to a regulator]` |
| Scribe | One line per event or decision, in UTC | Andrei, as a text file | `[VENDOR TO CONFIRM. Proposed: none; the scribe file is the first thing opened]` |
| Counsel | Confirms notification duties and wording | `[VENDOR TO CONFIRM: firm and contact. Proposed: engage one Spanish firm with cyber and data-protection practice before the first pilot goes live; name and contact go in the private contact sheet, not in this repository]` | none |

Rules while one person wears every hat: (1) the scribe file is the first thing opened;
(2) say in the record that all decisions were taken by one person; (3) do the plan's
two-person confirmation for irreversible outward actions (withdrawing a release,
publishing an advisory, notifying a regulator, rotating a signing key) with the backup or
counsel if either can be reached in the time available, and otherwise record why you
acted alone; (4) keep the contact sheet outside this public repository
(`[VENDOR TO CONFIRM: location. Proposed: the private keyorixhq/keyorix-private repository, plus an offline encrypted copy that is not on GitHub, so that a GitHub account compromise (scenario C) cannot take the sheet with it]`).

## 4. Intake

- **Channels (from `SECURITY.md`):** GitHub private vulnerability reporting on the
  repository, or `security@keyorix.com`. No other address is ours. The
  `security.txt` source and renewal are in [`../security/security-txt.md`](../security/security-txt.md).
- **Targets already stated in `SECURITY.md`:** acknowledge within 48 hours; initial
  assessment within 7 days; fix within 90 days of a validated report (a ceiling); one
  week advance notice before a High or Critical fix ships; a GitHub Security Advisory with
  a requested CVE on the day the fix ships. A report that describes a live compromise is
  answered the same hour.
- **Not stated anywhere yet:** a target for a *fix* under a live exploit, a pilot-specific
  acknowledgement or defect response time, and a time to disclose after a fix.
  `[VENDOR TO CONFIRM: fix target under active exploitation. Proposed: mitigation or workaround guidance within 24 hours of confirmation and a fixed release within 7 days, best effort and not a guarantee]`,
  `[VENDOR TO CONFIRM: pilot acknowledgement and defect response times. Proposed: acknowledge a pilot security issue within 1 business day and give a first response to a pilot defect within 2 business days, Spanish business days]`. Do not quote
  invented numbers.
- **Detection beyond reports:** GitHub secret scanning and push protection, Dependabot, an
  unexpected release or workflow run, a failing signature or attestation check, a failing
  audit verification in a customer report.
- At declaration open a private record `INC-YYYY-MM-DD-<slug>`, write the time of
  awareness (UTC), and split what is known, suspected and unknown. Do the plan's first-hour
  checklist.

## 5. Scenarios

### A. Reported vulnerability

1. Acknowledge (48 h), reproduce, assess severity; open a private GitHub security
   advisory draft and develop the fix in its temporary private fork, not in a public
   branch.
2. If exploitation is claimed or evident, raise to SEV1 or SEV2 and also run section 8's
   clock check the same hour.
3. A `fix(security)` change carries a regression test and a closure fragment in
   `docs/security-closures.d/` (see `CLAUDE.md`, "Closing a security fix").
4. Advance notice for High or Critical, then same-day publication, in this order:
   patched releases for each supported line, verified with the documented commands in
   `SECURITY.md`; then the GHSA with CVE; then the release notes and the
   `### Security` entry of the changelog.
5. **GHSA and CVE steps:** create the advisory draft; set ecosystem `Go` or the
   container/helm package as applicable, affected and patched ranges, CVSS severity and
   weakness class; request a CVE through the advisory (GitHub is the CNA used per
   `SECURITY.md`); credit the reporter unless they decline; publish on release day. Edit
   the advisory in place if it was wrong and say so in the next release notes.
6. Agree the disclosure date with the reporter in writing; no open-ended embargo. If the
   90-day ceiling cannot be met, explain it in writing and agree a revised date.
7. A flaw in a third-party library: report privately to that project, agree an embargo,
   land a guard on our side, and name nothing until upstream discloses
   (`scripts/fuzzing/DISCLOSURE-TRIAGE.md`).

### B. Compromised release, or a compromised or wrong signing/trust key

Two different things carry the name:

- **Release signing (keyless).** Release checksums and images are signed by cosign with
  the identity of the release or image-publish workflow, and have SLSA provenance
  (`RELEASING.md`; `SECURITY.md`, Verifying a Release). There is no long-lived private
  key to rotate; what can be compromised is the workflow, the repository, or a token
  (scenario C). A rogue artifact pushed with a stolen token would not carry a valid
  signature from the workflow identity, which is why users who verify can detect it.
- **Update and licence trust keys.** Offline update bundles and licence tokens are
  verified against public keys embedded in the binary at build time
  (`pkg/trust/keys.go`, set from `TRUST_UPDATE_KEYS` and `TRUST_LICENSE_KEYS`). The
  private halves are held by the vendor. See section 6.

Steps, for a suspect or malicious artifact, after the plan's snapshot-first rule:

1. Enumerate everything published in the window: git tags, releases, image digests and
   tags, chart versions, SBOMs. Compare against the last release you can prove clean.
2. Decide per artifact: legitimate, or malicious or unknown. When unsure, treat as bad.
3. **Yank or supersede (decision for the incident commander, confirmed by a second person
   if one exists):**
   - *Withdraw* (mark the release as not to be used, keep it listed with a notice, or
     take it back to draft; re-point mutable tags such as `latest` away from the bad
     digest): when the artifact is malicious or can harm a user who runs it correctly.
     The digest stays pullable by anyone who has it; say so.
   - *Leave up with a warning* and supersede: when the defect needs a specific condition
     and a fixed release is hours away.
   - *Supersede* always: ship a fixed release under a **new version**; never reuse a tag
     or version number.
   - Do not delete a version, tag or package until the evidence export is done and
     hashed.
4. Advisory within hours for a malicious artifact: affected versions and digests, how to
   verify, what to do if it ran (stop it, treat reachable secrets as exposed and rotate
   them), and the fixed version.
5. Re-verify the new release with the `SECURITY.md` commands before announcing.

### C. Compromised CI pipeline or maintainer account

1. Preserve first: export the organisation and repository audit logs, workflow runs,
   token and deploy-key lists, installed apps and OAuth grants for the window (retention
   is finite: `[VENDOR TO CONFIRM: GitHub retention on our plan. Proposed: export at declaration and never rely on retention; GitHub documents 180 days for organisation audit-log events (7 days for Git events) and 90 days by default for Actions logs, to be re-read against the organisation's plan]`).
2. Contain: revoke the credential, end the account's sessions, disable the release and
   publish workflows, remove unknown collaborators, keys, secrets and workflow edits.
   Check the repository variables and secrets (including `TRUST_UPDATE_KEYS` and
   `TRUST_LICENSE_KEYS`) for edits in the window.
3. Compare every release in the window with its workflow run and source commit. Anything
   you cannot trace is scenario B.
4. Rotate everything the credential could reach. Re-check branch protection and the
   break-glass bypass actor (`../security/SDLC.md`).
5. Rebuild on a clean path; a release after a CI compromise is built only after the
   workflow files and variables are reviewed line by line.

### D. Data-affecting defect in a release

Examples: a migration that loses or corrupts rows, a backup that cannot be restored, an
encryption path that writes undecryptable data, a key-handling bug.

1. Decide whether it is also a vulnerability (confidentiality or integrity of secrets):
   if yes, scenario A as well.
2. Stop the spread: withdraw or warn on the affected release as in B step 3; the warning
   says what to check and what to do before upgrading or restoring.
3. Reproduce on a copy; find the trigger condition; state precisely which versions and
   which configurations are affected.
4. Customer guidance leads with what to do: take a verified backup before anything else,
   which versions to avoid or roll back to (see
   [`../operator/upgrade-rollback.md`](../operator/upgrade-rollback.md)), how to detect
   damage (for example `keyorix-server admin verify-audit`), and how to recover.
5. The fix ships with a regression test; the release notes list the data effect in
   plain words. Open a private record even when no security fix is involved.

## 6. Signing and trust key rotation (issue #4889)

**Current state, checked on `origin/main`:**

- Published binaries embed no update or licence key yet. Custody was decided on 2026-12-01
  ([trust-key-custody.md](trust-key-custody.md), issue
  [#4889](https://github.com/keyorixhq/keyorix/issues/4889)); the first release with the
  public halves committed in `deploy/trust/` embeds them. Until then nobody can use
  offline bundles or licence tokens from a release, and there is no production key to
  lose. Interim custody, decided by Andrei on 2026-12-01 in #4889: until 1.0 the update
  and licence private keys are generated with `keyorix trust keygen` and kept on the
  maintainer's laptop (mode 0600, outside any repository, never in CI secrets), with an
  encrypted backup off the laptop. Nothing signed with them is promised to customers.
  Custody (hardware token or HSM, off the laptop) is revisited before 1.0.
- `pkg/trust` has no revocation list and no key expiry. A binary trusts every key it
  embeds until it is replaced. `DefaultRegistry` accepts several `keyID=pubkey` entries,
  so a new key can be added next to an old one, but only by shipping a new binary.

**Consequences for the plan, when keys exist:**

1. Rotation means: generate a new key pair (`keyorix trust keygen` prints the ldflags
   snippet) away from the machine that held the old one; build and verify a new release
   with the new key set; ship it by routes the customers already trust.
2. After a compromise, **old binaries keep trusting the old key**. Only replacing the
   binary closes the exposure. Dropping the old key from the new build removes trust in
   it; keeping it (an overlap period) keeps it. The decision and its reason go in the
   record. `[VENDOR TO CONFIRM: overlap policy. Proposed: one-release overlap for a planned rotation (listed for revisit before 1.0 in #4889); no overlap after a compromise, the new build drops the compromised key at once]`.
3. A forged bundle needs a delivery path to a customer. The advisory says that, without
   minimising it, and tells air-gapped customers how to obtain a fixed binary.
4. Licence tokens signed by a compromised key cannot be told apart from forgeries
   without a vendor record. Keep a register of issued tokens.
   `[VENDOR TO CONFIRM: register location and owner. Proposed: an append-only file (token id, customer, issue and expiry dates, key id) in the private keyorixhq/keyorix-private repository, owned by Andrei, created when the first token is issued, with an offline encrypted copy kept like the contact sheet so a GitHub compromise does not reach the only record]`.
5. Custody record: [trust-key-custody.md](trust-key-custody.md) (where each private half is
   stored and who can use it). Interim custody is stated above; backup and destruction of
   the private halves are not recorded yet:
   `[VENDOR TO CONFIRM: where the encrypted backup lives, and who signs once there is a second maintainer (both undecided in #4889). Proposed: backup on an encrypted offline medium kept away from the laptop, recorded in the private contact sheet; Andrei is the only signer until a second maintainer is named]`.
6. A check that the key list embedded in a built binary equals the published production
   fingerprint, failing the release when it differs, does not exist today. Written as a
   CI need, not done here: needs a change under `.github/workflows` and the release
   process, which this docs-only change does not touch.

## 7. Customer communication

Order: affected pilot and customer contacts first, then a public advisory for everyone who
may have installed an affected artifact, then the reporter, then regulators if counsel
confirms a duty. What to do comes before what happened; facts only, no speculation about
who did it.

- Channels: direct email to each pilot's security contact
  (`[VENDOR TO CONFIRM: customer contact register. Proposed: one row per pilot (organisation, security contact, backup contact, email, phone, agreed channel, contract notice period), created at signature and kept in the private contact sheet]`), the GHSA for public issues, the
  GitHub release notes and the changelog `### Security` entry. Do not use a channel the
  incident may have touched.
- The message states: affected versions and digests, how to check, what to do now, the
  fixed version, and the time of the next update.
- Contracts may set shorter notice periods than any law: read each signed pilot agreement.
  `[VENDOR TO CONFIRM: pilot contract notice terms. Proposed: tell an affected pilot within 72 hours of confirming an incident that affects their deployment, and within 24 hours for a financial-sector pilot; the shortest period in a signed agreement wins]`.
- Do not comment on a compromise to press or social media from this page; route to counsel.

## 8. Notification duties: clocks and what is not verified

**This is a description of texts, not advice.** Read from the official Official Journal
texts on 2026-12-02 unless marked. Whether any of these applies to Keyorix is open.

| Regime | Clock | Starts | Source |
|---|---|---|---|
| EU Cyber Resilience Act, actively exploited vulnerability | Early warning without undue delay and within 24 h; notification within 72 h; final report within 14 days after a corrective or mitigating measure is available | Becoming aware of an actively exploited vulnerability in the product | Reg. (EU) 2024/2847, Art. 14(1)-(2) |
| CRA, severe incident with impact on product security | Early warning 24 h; notification 72 h; final report within one month after the 72 h notification | Becoming aware of the severe incident. "Severe" is defined in Art. 14(5) and includes malicious code in the product | Art. 14(3)-(5) |
| CRA routing and user duty | Report to the CSIRT of the Member State of the main establishment, visible to ENISA, through the single reporting platform (Art. 16). Inform impacted users of the issue and of mitigations after becoming aware | n/a | Art. 14(7)-(8) |
| CRA application date | Article 14 applies from 11 September 2026; most other provisions from 11 December 2027 | n/a | Art. 71. The Commission's CRA reporting page (updated 23 Nov 2026) says the platform is operational and shows no postponement |
| NIS2 | Early warning 24 h; incident notification 72 h; final report within one month of the 72 h notification; intermediate report on request | Becoming aware of a *significant* incident (Art. 23(3)) | Directive (EU) 2022/2555, Art. 23 |
| DORA | Initial report within 4 h of classifying the incident as major and no later than 24 h from awareness; intermediate within 72 h of the initial; final within one month | The financial entity's duty; its ICT providers support it by contract | Reg. (EU) 2022/2554 Art. 19; Delegated Reg. (EU) 2025/301 Art. 5 |
| GDPR | Controller to the authority without undue delay and where feasible within 72 h; processor to controller without undue delay | Becoming aware of a personal data breach | Reg. (EU) 2016/679 Art. 33(1)-(2) |

Notes and open points (each is for counsel):

- **CRA scope.** Art. 14 has applied since 11 September 2026 for products placed on the
  market. `SECURITY.md` says Keyorix operates under this regime, and also carries an open
  note that pre-1.0 development tags may be outside it (`SUPPORT.md` says they are not
  placed on the EU market). Reconcile before relying on either.
  `[VENDOR TO CONFIRM: CRA position for pre-1.0 releases, with counsel. Proposed: report under Art. 14 from 11 September 2026 for every public release that can be downloaded in the EU, pre-1.0 tags included; counsel confirms; SECURITY.md and SUPPORT.md then say the same]`.
  The step-by-step CRA reporting procedure (deadline template, report templates,
  evidence list) is [`../security/cra-reporting-process.md`](../security/cra-reporting-process.md).
- **What triggers the 24 h clock** for a vendor is *actively exploited* vulnerability or
  *severe incident*; a report without evidence of exploitation is not obviously either.
  The record states why a decision "not yet" was taken and when it is re-checked.
- **NIS2.** Scope depends on size, sector (Annex I and II of the Directive) and national
  transposition. Whether a self-hosted software vendor is in scope is not concluded here.
  Implementing Regulation (EU) 2024/2690 was not read: UNVERIFIED.
  `[VENDOR TO CONFIRM: whether Keyorix SL is an in-scope entity, and the national CSIRT. Proposed: working position that Keyorix SL is not in scope (a micro-enterprise vendor of self-hosted software that runs no service for customers), counsel to confirm in writing; the CSIRT is the one of Spain, whose designation is still to be verified]`.
- **DORA.** Art. 30 contract terms and Implementing Regulation (EU) 2025/302 were not
  read: UNVERIFIED. The notice duties that reach Keyorix come through each financial
  customer's contract. `[VENDOR TO CONFIRM: contract clauses. Proposed: Keyorix has no direct DORA duty, being an ICT provider and not a financial entity; before signing a financial-sector pilot read the customer's Art. 30 clauses and offer the 24-hour notice of section 7]`.
- **GDPR.** Art. 34 (notice to data subjects) was not read: UNVERIFIED. Keyorix has no
  telemetry, so a breach usually concerns company data (contacts, staff) only.
  `[VENDOR TO CONFIRM: controller or processor role. Proposed: controller of its own business data (contacts, staff, licence buyers); neither controller nor processor for customer secrets, because it has no access to them; if pilot support ever involves a customer's personal data, a processor clause is signed first]`.
- A proposed simplification of incident reporting (the "digital omnibus") could not be
  confirmed from a primary source; treat any such proposal as not adopted until the
  Official Journal says otherwise. Re-check all of this table before first use.

Practical rule: for a SEV1, write the time of awareness, ask counsel in the first hour
whether any clock started, and record the answer.

## 9. Evidence preservation

Follow section 6 of the plan. Short form: record time and hands; export to a restricted
location that is not the suspect system and write each file's SHA-256 into the record;
keep read-only copies of suspect artifacts and never run them on a machine holding
credentials; take the exports before revoking or deleting; keep the final record for
`[VENDOR TO CONFIRM: retention period, with counsel. Proposed: 5 years after closure, the general civil limitation period in Spain, with personal data inside the record minimised as soon as it is not needed]`. For the vendor scenarios add:
the repository variable and secret edit history, the workflow run that built each
suspect release, the embedded key list extracted from each suspect binary, and the
signature, certificate and transparency-log evidence.

## 10. Post-incident review

Within 5 business days of closing. Copy this template into the private record.

```
Incident: INC-YYYY-MM-DD-<slug>      Scenario: A / B / C / D      Severity (max): SEV_
Awareness time (UTC):           Contained (UTC):           Closed (UTC):
Hats and who wore them:

1. Summary (three sentences, facts only)
2. Timeline (UTC, one line each; first signal to close)
3. Impact: versions, digests, customers, data. Confirmed / possible / ruled out
4. Detection: how we found out; how long it was live before we did
5. What worked
6. What did not work, or was slow, or missing
7. Decisions: yank/supersede, advisory timing, notifications (who decided, what was known)
8. Clocks: which regimes were checked, the answer, who confirmed
9. Corrective actions: action | owner | date | the check that fails if it regresses
10. Plan and runbook changes made (links)
```

Each corrective action needs a check that fails when it regresses (`CLAUDE.md`,
"prefer the machine-checked over the asserted"), or a stated reason it has none.

## 11. Open items for Andrei

All marked `[VENDOR TO CONFIRM]` above: named backup; counsel; contact sheet and customer
contact register; fix target under active exploitation; pilot response times; custody of
update and licence key backup location and second signer (#4889), overlap policy, token register; CRA position for pre-1.0;
NIS2 scope; DORA contract terms; GDPR role; evidence retention; GitHub log retention.
