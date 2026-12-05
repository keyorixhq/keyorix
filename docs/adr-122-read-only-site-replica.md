# ADR-122: Read-only site replica for disconnected sites (leaf node)

**Status:** Proposed (2026-11-25, amended 2026-12-05). Preliminary: recorded so the evidence and the
design are not lost. Not accepted until Andrei approves. The reopening trigger below (two or more
independent prospects) is not met. No code follows from this ADR.
**Pending input:** three choices below are to be re-checked after a prospect call and may change:
no key escrow (decision 1), no lease override (decision 6), and no human users on a site
(decision 3). Each is marked *(pending input)* where it appears.
**Date:** 2026-11-25
**Origin:** Follow-up interview with the author of the 2026-11-21 devops.org.ru review (an
infrastructure lead who runs Vault). Notes: a private Keyorix planning note dated 2026-11-25
(follow-up interview), kept outside this repository; the facts this ADR relies on are restated
in Context below so the ADR can be read without it.

## Non-negotiable invariants this ADR must not weaken

- **Audit-before-disclosure** ([ADR-115](adr-115-local-audit-journal.md) states it): a secret value
  is never returned before its audit record is durable. A site must meet this on its own, with no
  link to the centre.
- **Authorization is not widened.** `core.Authorize` stays the only place that grants access.
- **Fail closed.** A site that cannot prove its state refuses; there is no weaker-fallback switch.
- **Immediate revocation (#G18)** is stated per replica. A site that is offline cannot honour it;
  this ADR must say so plainly and bound the gap (see decision 6), not hide it.

## Context

Keyorix is built for on-premise and air-gapped deployments, but every deployment today is one
logical store. Nothing lets a central installation manage many sites that lose their link.

One evaluator described the case unprompted: a remote site where several services use a local
database and message broker, the link to the centre drops, the nearest administrator is three
hours away, and everything must come back by itself after a power cut. He would consider Keyorix
with SQLite on the site gateway, per site and not per sensor. What would decide a roll-out to
fifty branches is a central view of which sites have already rotated a password and which still
wait for connectivity.

Asked whether the model is "only the centre can change secrets, sites receive them and nobody
edits on a site", similar to an Active Directory read-only domain controller, he answered
"rather yes", because he would not trust branches given possible link loss. He called it one of
the possible variants, not a requirement. He also noted that fibre outages are now repaired
within about an hour, so the offline window is hours, not weeks.

## Evidence level, stated honestly

One voice. He is an evaluator, not a prospect, and he tested v0.96.3 on an empty stand; the
site scenario is his pilot idea, not something he ran. This ADR therefore records a hypothesis
and its design constraints.

A second remark from the same evaluator is a requirement on the design, not on a site: horizontal scaling of the centre is mandatory, and the nodes must not be synchronised through a key-value store of the etcd kind. His reason is experience: a split brain when one data centre drops, then a hard recovery. Recorded as input from one voice, like the rest.

**Reopening trigger:** two or more prospects who need central management of disconnected
sites. Until then no implementation work starts. No website claim of edge or IoT readiness
(the "Edge & IoT ready" wording, removed earlier; the decision is recorded in the planning
notes, not in this repository) is made until the capability exists and is benchmarked.

## Proposed model (hypothesis)

- **One writer.** Only the centre creates, changes and rotates secrets. A site holds a read-only
  encrypted replica of a named subset of secrets and serves reads to local services.
- **No local edits.** A site has no write path for secret values, so a stolen or tampered
  gateway cannot become a source of truth.
- **Pull, outbound only.** The site initiates sync to the centre when a link exists, so branch
  firewalls need no inbound rule.
- **Per site, not per device.** The unit is a gateway or small server running the existing
  single binary with SQLite.

## Trust statement

The centre is the root of trust for a site. A hostile centre is out of scope. A site
administrator with root is trusted with that site's subset and with nothing else: the control is
the subset boundary, not anything running on the gateway. A lease binds an untouched gateway
only. After theft of a gateway the site's subset is treated as disclosed and rotated; `site
revoke` prints that list.

## Decisions (proposed, 2026-12-05)

This section replaces the earlier list of open design points. Choices that depend on a
prospect's answer are marked *(pending input)*; what is still undecided is listed under "Still
open".

1. **Restart with no link.** The site KEK is generated on the site and sealed to its TPM. The
   centre does not issue it and never holds it; neither does anyone off site hold a site KEK or
   a recovery code. A lost site is re-enrolled and resynced from the centre. Site mode refuses
   KEK providers that keep the key on the data disk. For a site replica that can be rebuilt from
   the centre, [ADR-117](adr-117-tpm-sealed-kek-pcr-policy-recovery.md) D3 (recovery code
   required under a PCR policy) is waived *(pending input)*. Protection against theft of the
   whole gateway depends on ADR-117 (Proposed); on main the seal has no boot-state policy and
   protects a pulled disk only. *Open:* PCR mode.
2. **Audit offline.** A site audits into its own [ADR-029](adr-029-audit-log-tamper-evidence.md) chain at `strict`; no separate
   journal is used and [ADR-115](adr-115-local-audit-journal.md) stays Parked. In the first
   version each status message carries only the site's chain head, which the centre records in
   its own chain as reported by the site. Site audit rows go to the customer's own SIEM
   (`audit.siem`). The centre may check links; it cannot check site checkpoints and does not
   treat site rows as verified. Operational logs are not replicated by Keyorix at all: they go to
   the customer's own log stack. *Open:* whether a later slice collects rows at the centre;
   retention of rows not yet anchored.
3. **Service identity.** [ADR-030](adr-030-machine-token-authentication.md) machine tokens, verified locally by hash. The feed carries the
   machine identities, token hashes and role bindings of the site's projects. Human users are
   not replicated in the first version: machine identities only, people use the centre.
   Reopen if a prospect needs local human access with the link down *(pending input)*. *Open:*
   OIDC on a site ([ADR-075](adr-075-airgap-oidc-federation.md)).
4. **Rotation with lag.** Bounded overlap. The previous credential is retired when every
   subscribed site has acknowledged or one lease length (the longest among those sites, plus a
   margin) after the rotation, whichever is first. "Valid until every site acknowledges" is
   rejected: a site that never returns would hold a credential open without limit.
   Acknowledged means the site committed the change, not that a service re-read it. Dynamic
   secrets ([ADR-035](adr-035-dynamic-secrets.md)) are not issued by a site. *Open:* the
   dual-validity mechanism at the target.
5. **Fleet view.** Status only, built first. The centre computes pending and current from its
   own feed numbers; the site supplies its position, lease end, audit head, clock, version and
   free disk. No values, no tokens.
6. **Offline lease.** Every successful pull returns a signed lease. At lease end the site
   refuses every disclosure of a replicated value, audits the refusal, and keeps running,
   reporting and pulling. There is no local override: the lease length is the only setting, with
   no `insecure_` opt-out and no break-glass path *(pending input)*. The lease length is
   explicit per site and has no default: enrolment refuses without a value. The lease uses a
   durable clock high-water mark (the ADR-112 Amendment 5 pattern); on a gateway with no battery
   clock it bounds powered-on time only. Maximum revocation lag on a site equals its lease. The
   audit-outage policy does not apply to lease expiry.
7. **Site-originated data is untrusted.** As before, plus: a site is a principal with no RBAC
   permission and a closed set of endpoints; the site id comes from its key; site input is
   stored apart and feeds no decision except the acknowledgement number, checked against the
   centre's own feed. See [ADR-083](adr-083-remote-storage-cli-only.md) and
   [ADR-085](adr-085-node-credential-permission-scope.md).
8. **Replication mechanism.** A one-way change feed. The centre numbers each change to a site's
   subset in the transaction that makes it, so that no number is visible before all lower ones.
   A batch carries the ordered entry metadata, the newest value of each object encrypted to the
   site's own key, the hash of the previous batch, the feed epoch, a lease and the centre's
   signature. **One centre signing key signs every site's feed, and the site id is bound inside
   the signed header**; per-site separation comes from the encryption to each site's own key,
   not from a signing key per site. The site pulls, verifies, applies in one transaction, and
   acknowledges with its position and chain hash in the next request. A position only moves
   forward. A new epoch, issued when the centre is restored, causes a full resync. A site
   presenting an older position or a stale request token is held until an operator at the centre
   re-admits or revokes it. Raft, block-level replication and PostgreSQL logical replication are
   not chosen: each fails the subset, same-engine or re-encryption requirement. Statements about
   those products are general knowledge and must be verified against current documentation
   before acceptance.

## Site mode

Tables are either centre-owned, written only by feed apply, or site-local (audit, sync state,
lease, clock mark). Every mutating route for a centre-owned object is refused. Dynamic secrets,
rotation executors, Connect and anything that needs a network target are off. Audit level is
`strict`. If the audit row for an apply cannot be written, narrowing entries are applied with an
owed row, widening entries wait, and the position does not advance.

## Replication mechanism: requirements and options considered

The evaluator confirmed that one-way replication is simpler to build and safer than two-way,
because the state of a remote box cannot be trusted. He added that if it is built, it should use
a proven resilient mechanism, naming block-level replication or Raft, and said Raft has a good
record. His remark is recorded as input, not as a decision. Requirements the mechanism must meet,
taken from the decisions above:

- A site receives only its own subset of secrets, never the whole store (decision 8).
- The site starts the connection and the centre needs no inbound path (model above).
- It tolerates links that are down for hours, resumes where it stopped, and applying a batch
  twice changes nothing.
- It runs on SQLite on a small gateway and does not turn Keyorix into a different storage engine.
- What the site holds is re-encrypted for that site, so a copy of the site's data does not
  expose the centre's keys.

Options considered against those requirements (decision 8):

| Option | Fit | Concern |
|---|---|---|
| One-way change feed built in Keyorix: the single writer numbers every change to a site's subset, the site pulls batches after its last acknowledged number, applies them idempotently, and acknowledges | Meets all five requirements; no election or quorum is needed because there is one writer | The code is ours to write and prove; needs the fault-injection tests the project already uses for storage |
| Raft, with the site as a non-voting follower | Mature, well understood; lag of a follower does not affect the centre | One log carries everything to every follower, so there is no per-site subset unless there is one log per site (fifty groups at the centre); it replaces the storage layer rather than sitting on SQLite or PostgreSQL; its main gain, failover of the writer, is a different problem from centre-to-site replication |
| Block-level replication of the database | Simple to describe | Copies the whole encrypted store under the same keys, which breaks the subset and re-encryption requirements; replicates corruption and tampering as faithfully as data |
| PostgreSQL logical replication | Native, row filters exist in recent versions | Sites run SQLite; ties the site to PostgreSQL |

Centre availability (several central nodes, failover of the writer) is a separate question from
this ADR, but the evaluator's requirement above constrains how it may be answered. What exists
today (ADR-039, Accepted): several identical stateless API replicas behind a load balancer, all
using one PostgreSQL; the audit chain and the background schedulers are serialised with
PostgreSQL advisory locks; there is no node-to-node synchronisation and no consensus store in
Keyorix. That design has no split brain of its own, because there is one writer, the database.
It moves the question to the operator's PostgreSQL high availability, which Keyorix does not
provide and does not describe for a multi-data-centre case; known caveats are in ADR-039 (login
rate limit counted per replica, schema-epoch rolling upgrade gap). Whether the multi-replica
behaviour holds under test has not been verified for this ADR. Rule for any later design of the
centre: no consensus or key-value store added to the secrets path, and one writer at any moment
(the same shape as the one-way change feed above, which also has one writer by construction).
Raft or similar stays a candidate only if it is shown not to bring that failure mode back.

The statements about Raft and PostgreSQL in the table are general knowledge and must be verified
against current documentation before this ADR is accepted.

## Amendments this ADR needs elsewhere before code

None of these is made yet. Each of the four ADRs carries a short "Pending amendment from ADR-122
(Proposed)" note that points here; the ADR text and status are otherwise unchanged.

- [ADR-112](adr-112-secure-by-default-baseline.md): revocation is immediate at the centre and
  bounded by the lease on a site; the lease is shown in posture and logged at start; site mode
  forces `strict`; the feed, like update bundles, never moves backwards.
- [ADR-117](adr-117-tpm-sealed-kek-pcr-policy-recovery.md): recovery-code waiver (D3) for a
  rebuildable site replica *(pending input)*.
- [ADR-039](adr-039-ha-deployment.md): a site is not an HA replica and cannot be promoted; feed
  numbering is serialised across centre replicas.
- [ADR-035](adr-035-dynamic-secrets.md): no dynamic secrets on a site.

## Still open

PCR mode and hardware; collection of site audit rows at the centre beyond the first-version
head anchor, and retention of rows not yet anchored; OIDC on sites; the dual-validity mechanism
at the rotated target; removable-media transport; a guard against a mass delete from a faulty
centre; footprint and read rate on gateway hardware (unmeasured); behaviour of several centre
replicas under test (unverified).

Closed by the 2026-12-05 decisions above: custody of the feed signing key (one centre key, site
id bound in the header), the lease default (none), human users in the first version (not
replicated), and whether the recovery-code waiver is wanted (yes, *pending input*).

## Alternatives not chosen (so far)

- **Central only, sites call home.** Fails the stated requirement: services must start with no
  link.
- **Independent Keyorix per site, managed by hand.** This is today's behaviour and is what the
  fleet view is meant to replace; no central rotation visibility.
- **Multi-writer replication between sites.** Rejected for the first version: conflict
  resolution and a larger attack surface, for a need nobody has stated.
- **A signing key per site.** Not chosen: the centre holds every key either way, so it adds key
  handling without protection against a compromised centre.
- **Centre escrow of site keys, a recovery code held off site, or a local lease override.** Not
  chosen (decisions 1 and 6); both are *pending input*.

## Questions for prospects

Kept in planning notes outside this repository. They are not copied here.

## Consequences

Nothing changes in the product today. If accepted later, this adds a sync protocol, a
status-reporting API, a per-site replica scope and an offline-lease setting, and it depends on
the unseal and offline-identity decisions above. Each of those needs its own ADR or amendment
before code.
