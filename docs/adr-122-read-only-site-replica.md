# ADR-122: Read-only site replica for disconnected sites (leaf node)

**Status:** Proposed (2026-11-25, amended 2026-12-05). Preliminary: recorded so the evidence and the
design are not lost. Not accepted until Andrei approves. The reopening trigger below (two or more
independent prospects) is not met. No code follows from this ADR.
**Pending input:** three choices below are to be re-checked after a prospect call and may change:
no key escrow (decision 1), no lease override (decision 6), and no human users on a site
(decision 3). Each is marked *(pending input)* where it appears.
**Decisions of 2026-12-10:** Andrei accepted the recommended option of each question the
2026-12-05 design work put to him (the choices recorded under "Decisions" below), and asked for
the design to cover sites on PostgreSQL as well as SQLite; that is Amendment A. The reopening
trigger is unchanged, so code still waits for it, and the *(pending input)* items stay open to a
prospect call. The questions of Amendment A (A11) have no recorded answer yet.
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

## Amendment A (2026-12-18): a site on PostgreSQL, and the first buildable slice (FIX-SITE-REPLICA-PG-DESIGN-1)

**Status: Proposed.** Design only; no code follows from this amendment until Andrei approves it
and decides A11.1. It does not change decisions 1 to 8, "Site mode" or "Trust statement" above,
and it does not change [ADR-117](adr-117-tpm-sealed-kek-pcr-policy-recovery.md) Amendment B.
Where a question would change one of them, it is listed in A11 with two options and a
recommendation, and the text above stays as it is until Andrei decides. Written against
origin/main `93c14c75e`. Statements about PostgreSQL behaviour that are not backed by code in
this repository are marked **[GK-U]** (general knowledge, unverified).

Words used: **tier S**, a site on SQLite (one gateway); **tier P**, a site on PostgreSQL (a large
location with its own data centre, several Keyorix processes over one site database); **site
cluster**, the Keyorix processes of one tier P site. A site cluster is not an
[ADR-039](adr-039-ha-deployment.md) replica set of the centre: it never writes centre-owned
objects except through feed apply and is never promoted.

### A1. The question and the short answer

What changes if the site store is PostgreSQL, with the same change feed, the same lease, the same
per-site encryption and the same one-writer rule? **The feed, its format, its signing, the
per-site encryption, the lease rules and the trust statement do not change.** Four things do:

1. Feed apply must be correct with several processes able to apply (A2, C6).
2. A site cluster needs one KEK on several hosts; today's TPM provider makes one KEK per host
   (A4).
3. A PostgreSQL failover at the site can move the site's position backwards, which decision 8
   treats as a rollback (A2, C8).
4. Audit on a site cluster inherits the PostgreSQL audit path: the cluster-wide append lock
   ([ADR-131](adr-131-audit-chain-append-scaling-across-replicas.md)) and published anchors
   ([ADR-127](adr-127-published-audit-anchors-rollback-detection.md)) in place of the SQLite
   witness (A7).

### A2. The feed-apply contract, independent of the engine

The contract is what both tiers must satisfy and what one shared test suite checks (A9). Each
item names the test class that proves it.

- **C1. Verify before any write.** Signature, format version, site id in the signed header
  equal to the site's own id, feed epoch, and length bounds are checked before a transaction is
  opened. A batch that fails leaves the database unchanged. (Fuzz on truncation and bit flips;
  byte-for-byte or row-for-row comparison after refusal.)
- **C2. One transaction.** Within one database transaction: re-check position and chain hash,
  decrypt each value with the site's private key and encrypt it under the site DEK, upsert or
  tombstone the centre-owned rows, write one audit row "feed applied a..b", advance the position
  and chain hash, store the lease. Commit or nothing. (Crash at every write point.)
- **C3. Numbering.** A batch is accepted only if its first number is the stored position plus
  one and its previous-batch hash equals the stored chain hash. A position only moves forward.
- **C4. Idempotent.** Applying a batch that is already applied is a no-op that reports "already
  applied"; it is not an error and changes nothing. (Apply twice equals apply once.)
- **C5. Acknowledgement.** The acknowledgement is the position and chain hash sent in the next
  pull request. The centre accepts an acknowledgement only if it matches its own record for that
  number; the centre's stored acknowledgement only moves forward.
- **C6. One applier at a time, enforced by the database.** Correctness rests on the C3 check
  made under a lock on the site's sync-state row inside the C2 transaction, not on any
  scheduler or leader choice. A second applier that loses the race sees the new position and
  falls into C4.
- **C7. Short transaction, audit row last.** The apply transaction writes its audit row as its
  last statement and a batch has a size bound, because on both engines the audit append
  serialises every audited read of the site while it is held (SQLite: the one writer;
  PostgreSQL: the cluster-wide audit lock of ADR-131).
- **C8. Regression is a hold, not a repair.** A site whose stored position or ratchet token is
  older than the centre's record is held until an operator at the centre re-admits or revokes
  it (decision 8, unchanged). The site never rewinds or skips by itself.
- **C9. Readers see apply atomically.** After commit, every process of the site serves the new
  state within a stated bound; no process serves a value newer than the stored position or one
  that was tombstoned before the position it reports.
- **C10. Narrowing first under audit failure.** As "Site mode" says: if the audit row cannot be
  written, narrowing entries are applied with an owed row, widening entries wait, the position
  does not advance.

What is engine specific:

| Concern | Tier S (SQLite) | Tier P (PostgreSQL) |
|---|---|---|
| C2 transaction and C6 lock | `BEGIN IMMEDIATE` on the one writer; one process, so C6 holds by construction | `SELECT ... FOR UPDATE` on the site sync-state row inside the transaction; a scheduler advisory lock (the ADR-039 pattern) picks one puller to save work, but is not what keeps C6 true |
| Durability of the commit | `synchronous=FULL` (ADR-112) | `synchronous_commit` on for the apply transaction; the site's own PostgreSQL replication decides what survives a failover (C8 row below) |
| C7 audit append | Same connection, same transaction | Takes the ADR-131 audit lock; holding it during a long apply stops every audited read on every process of the site |
| C9 visibility | One process; its caches are invalidated in process | Every process has its own caches. Apply must advance the same cache epochs a normal write advances (the secret-version cache epoch already used by ADR-039 replicas), and the short-lived token cache adds its time to live to the revocation lag of a suspended machine token |
| C8 regression sources | Image rollback or restore of the gateway disk | The same, **plus** a failover of the site's PostgreSQL with asynchronous replication, which can lose the newest applied batches and the newest ratchet token. That looks exactly like a rollback and is held. Tier P therefore needs synchronous replication at the site database, or accepts a hold and an operator re-admit after each lossy failover (A11.5) |
| Lease clock mark | One clock | One clock per process; the durable mark is one row in the site database, effective time is the later of the process clock and the mark. A process with a clock ahead moves the mark forward and shortens the lease for all (fails closed) |
| Database owner | The gateway's root | The site's database administrator, who can write rows directly. Same standing as the site administrator in the trust statement: trusted with the subset, nothing else |
| Empty database at enrolment | The data file | One database per site; enrolment refuses a database that holds any Keyorix table rows. A site database is never shared with the centre or with another site |

### A3. Which sites need PostgreSQL

The reason for tier P is availability and operability, not throughput. Today audited reads on
PostgreSQL do not grow when Keyorix processes are added over one database; they fall, because
every append is serialised by one lock. The figures are in ADR-131 "Measurements"; the planned
fix is ADR-131 steps 1 and 2 (Proposed, not built). Until that is built, a site cluster buys
"no single box", not more audited reads per second. No figure exists for audited reads on SQLite
on gateway hardware: that benchmark has not been run.

| Site profile | Tier | Why | What the site gets |
|---|---|---|---|
| Gateway or small server; tens of client services; reads mostly at start and renewal; no on-site operator | S | One process, one file, no database to run. Loss of the box stops new reads until it is replaced; services keep what they already read | What decisions 1 to 8 describe |
| Location with its own data centre; already runs PostgreSQL with high availability; must survive the loss of one host without a visit; on-site operations team | P | Several Keyorix processes behind a load balancer over the site's PostgreSQL; a process or host can fail without a visit; database failover is the operator's PostgreSQL, as for the centre (ADR-039) | No single Keyorix box. Not: more audited reads per process added (until ADR-131 is built), automatic re-admit after a lossy database failover (C8), any Keyorix-provided database high availability |
| Site whose estate is so large that it is effectively a centre of its own (many database clusters, thousands of clients) | Neither, as a replica | It is a separate installation with its own writer; a feed between two writers is not in this design | Out of scope (A8) |

Threshold between S and P: **a guess**, to be replaced by the gateway benchmark. A site that
needs more than a few hundred audited reads per second in a burst after a power cut, or that
must keep serving through the loss of one host, should be tier P; everything else starts on
tier S.

### A4. The KEK on a site cluster

Today the TPM provider generates a random KEK on first use and seals it to that host's TPM
(`internal/crypto/tpm_provider.go`). Two hosts therefore make two KEKs and cannot share one DEK;
ADR-039 HA uses `file` or `env` so that every replica gets the same KEK, which site mode refuses
(decision 1). The keys that sign audit checkpoints and evidence are derived from the KEK bytes
(`internal/encryption/keymanager_lifecycle.go`, HKDF over the KEK), so every process of one
site must hold the same KEK, not only the same DEK. Options:

- **K1. One site KEK, sealed on every node.** Enrolment of the first node generates the site KEK
  in that node (as today). A joining node creates a key pair inside its own TPM that cannot be
  exported, proves possession to an existing node, and receives the site KEK encrypted to that
  key, then seals it under its own TPM and policy. Needs: an import path in the TPM provider
  (seal a given KEK, only into an empty key directory, keeping ADR-117 D21.1), a join command
  authorised at the centre, and a node list in the site database. Nothing else in key handling
  changes.
- **K2. One key per node, the DEK wrapped once per node.** Each node keeps its own TPM-generated
  KEK; the DEK is wrapped under each of them. Needs: several wrappings of one DEK in the key set
  (not on main), and moving the checkpoint and evidence key derivations from the KEK to a key
  shared by the site, which changes ADR-029 verification inputs.
- **K3. An external KMS or HSM at the site.** The site's own key service unwraps the DEK through
  the existing `exec` or KMS provider types; no TPM is involved. This conflicts with ADR-117
  D16 (on a site the `tpm` provider is the only provider) and D19.3 (a host with no TPM cannot
  enrol), both decided by Andrei on 2026-12-05. It can only be offered after a change to those
  decisions (A11.3).

Honest statement per mode, consistent with ADR-117 Amendment B "Honest claims" and its D20:

| Mode | Disk or database copy only | One node stolen whole | Root on a running node |
|---|---|---|---|
| Tier S, TPM, mode `none` (main today) | Does not open | Opens: the box boots and unseals | Opens |
| Tier S, TPM, `signed-uki` or `pcrlock`, with the D20 root filesystem condition | Does not open | Designed not to open if booted from other media; opens if booted unchanged | Opens |
| Tier P, K1 or K2, same TPM modes on every node | Does not open (database host holds no key) | As tier S for that node, **and** the stolen node holds a key to the whole site subset, so every node is one more box whose theft discloses the subset | Opens |
| Tier P, K3 | Does not open | Opens for as long as the node's credential to the KMS is valid; the KMS can then refuse it | Opens |

In every row the remedy after a theft is the same as decision 1 says: treat the site subset as
disclosed and rotate it. A site cluster has more boxes to steal than a gateway; that is the cost
of "no single box" and must be said to the customer.

### A5. PostgreSQL logical replication, assessed again

With a tier P site, "the site runs SQLite" is no longer a reason against it. Assessed again on
the requirements and on the decisions above **[GK-U]** for the PostgreSQL facts:

| Requirement | Logical replication from the centre database to a tier P site |
|---|---|
| Per-site encryption | Fails. Rows arrive as stored, encrypted under the centre DEK, so the site would need the centre DEK. Avoiding that means the centre keeps per-site re-encrypted copies in per-site tables, which is the feed built in tables, with replication as transport only |
| Lease | Fails. Nothing signed tells the site how fresh it is; a lease row would need site-side code anyway |
| Subset binding | Partly. Row filters exist, but every replicated table needs a site column or a per-site table, and the subset is a join (project, environment, identities, bindings) that a row filter does not express |
| Audit | Fails. The replication worker writes rows without passing through Keyorix, so the site's chain records no apply |
| DEK and credentials | Fails. Every site holds a login to the centre's database that is able to replicate; a stolen site carries it. The centre database port must be reachable from every site |
| Absent site | Weak. The centre keeps write-ahead log for an absent subscriber; the cap on that ends in a full resync |
| Tier S sites | Not served: a second mechanism would be needed |
| Where it would help | Initial copy and resume are mature and not ours to prove |

**Verdict kept, reasons revised:** not chosen. It fails per-site encryption, lease, audit and
the credential boundary, and it would split the fleet into two mechanisms. Its one benefit,
transport, is not where the risk of the feed lies.

### A6. Subset enforcement and row-level security

[ADR-103](adr-103-tenancy-rls-second-layer.md) (row-level security as a second layer) is
Accepted and not built. The subset does not depend on it. It is enforced at the producer: one
function at the centre computes a site's subset from its binding and is the only producer of
feed entries (decision 8), and a property test holds that nothing outside the binding appears in
any batch. A site database holds only its subset, so row-level security on the site adds
nothing for the subset; inside the site, `core.Authorize` decides as everywhere. If ADR-103 is
built later, the producer may run its reads under the site's bound projects as a second layer.
Neither tier needs ADR-103 first.

### A7. Audit on a tier P site

- **Chain.** One ADR-029 chain per site, shared by every process of the site cluster through
  the site database, never merged into the centre's chain (decision 2, unchanged). Appends take
  the ADR-131 lock, so C7 applies.
- **Durability.** "Site mode" requires `strict`. ADR-112 Amendment 3 makes `standard` the
  PostgreSQL default; site mode on tier P keeps `strict` unless Andrei decides otherwise
  (A11.4).
- **Rollback of the whole trail.** On SQLite the witness file detects an older copy of the
  database on the same device. On PostgreSQL it does not exist; ADR-127 published anchors do
  (`audit.anchor_publication.dir`). A tier P site publishes anchors to a directory the site's
  database administrator cannot rewrite (A11.6). Independently, every status message gives the
  centre the site's chain head, which the centre records in its own chain (decision 2): that is
  an anchor outside the site for both tiers.
- **Checkpoints.** Verifiable on the site only, because their key derives from the site KEK
  (decision 2, unchanged); under K1 every node derives the same key.

### A8. What stays out

A writer at a site, or a feed between two writers; site-to-site anything; Keyorix-provided
PostgreSQL high availability or failover at a site; automatic re-admit after a regression;
human users on a site (decision 3); shipping site audit rows to the centre; dynamic secrets,
rotation executors and Connect on a site; removable-media transport; Raft or any consensus store
(see "Replication mechanism" above); any website, customer or marketing statement.

### A9. The first buildable slice

The smallest basic replication that paints neither engine into a corner: the A2 contract, one
SQLite site, the centre as the only writer of centre-owned objects, one change feed, one lease,
per-site encryption.

**In:** site registry, one-time enrolment token and site keys at the centre; binding to
(project, environment); per-site numbering inside the mutation transaction on the centre's
engine (SQLite and PostgreSQL centres, since centres run on both); batch builder as the only
subset producer, for static secret values and for the machine identities, token hashes and role
bindings of the bound projects; signing and per-site encryption; site mode with the write guard,
`strict` and the KEK-provider check; pull, C1 to C10 apply on SQLite, acknowledgement, lease
with the durable clock mark, ratchet token; status upward with the audit head; `site revoke`
printing the subset to rotate; a read-only fleet status API.

**Out:** everything in A8; tier P (A10); fleet UI beyond the API; TPM PCR modes (ADR-117); the
mass-delete guard; feed-signing key rotation (the format reserves `key_id`).

**The corner it avoids.** The apply code reaches the database through one small storage port
(open the apply transaction, lock and read sync state, upsert, tombstone, append audit, store
position and lease). The contract tests take a store factory and run against every engine that
is registered. The slice registers SQLite only; tier P registers PostgreSQL and must pass the
same suite unchanged. No test is skipped for an engine.

**Red-first tests:**

| # | Test | Engine |
|---|---|---|
| 1 | Nothing outside a site's binding appears in any batch (property test, random bindings and changes) | centre, both |
| 2 | A batch for site A does not decrypt with site B's key | none |
| 3 | Two concurrent changes on two centre processes over one PostgreSQL never make a number visible above an uncommitted lower one | centre, PostgreSQL |
| 4 | Every mutating route for a centre-owned object is refused in site mode; a new unguarded route fails the test | site |
| 5 | Apply twice equals apply once; out-of-order and wrong-hash batches are refused; database unchanged after refusal (C1, C3, C4) | contract suite |
| 6 | Crash at every write point of apply leaves old or new state and the chain verifies (C2) | contract suite |
| 7 | Truncated or bit-flipped batches are refused (fuzz) | none |
| 8 | A read with the centre unreachable succeeds, and its audit row is committed before the value is returned | site |
| 9 | A read after lease end is refused with the lease error and audited; health reports it; a pull restores reads | site, injected clock |
| 10 | Clock set back and process restarted: lease end does not move | site, injected clock |
| 11 | A machine token suspended at the centre works before sync, is refused after sync, is refused after lease end without sync | both |
| 12 | A site principal is refused on every `/api/v1` route; site A asking for site B's feed is refused | centre |
| 13 | Site data rolled back to a snapshot: next pull held, status shows it, re-admit converges (C8) | both |
| 14 | Centre rewound and numbers reused: the site applies nothing and does not report "in sync" | both |
| 15 | Two appliers race on one batch: exactly one applies, the other reports "already applied" (C6) | contract suite |
| 16 | Malformed or oversized status changes nothing at the centre | centre |

Tests on gateway hardware, a real power cut, a full filesystem and a TPM other than the
in-process reference simulator are pending hardware or the e2e VM.

**Sessions, in order (not started; sizes are guesses):**

| # | Session | Model | Rough size |
|---|---|---|---|
| 1 | Feed format, signing, per-site encryption, verification, fuzz (tests 2, 7); no storage | Opus | ~500 lines plus tests |
| 2 | Centre: site registry, enrolment, binding, per-site numbering, batch builder (tests 1, 3, 12) | Opus | ~600 plus tests |
| 3 | Site mode: table classes, route write guard, features off, `strict`, KEK-provider check (test 4) | Opus | ~400 plus tests |
| 4 | Storage port, contract suite, SQLite apply, pull, acknowledgement, lease, clock mark, ratchet (tests 5, 6, 8 to 10, 13 to 15) | Opus | ~700 plus tests, may split in two |
| 5 | Machine identities, token hashes and role bindings in the feed (test 11) | Opus | ~400 plus tests |
| 6 | Status upward, fleet status API, `site revoke` worklist (test 16) | Sonnet | ~400 plus tests |
| 7 | Operator documentation and a two-process journey on one machine | Sonnet | docs and one journey |

**Throw-away if tier P never comes:** the storage port is one small interface with one
implementation; nothing else is tier P work. If no site replica is ever deployed, all seven
sessions are the cost.

### A10. What tier P adds later (not started)

| # | Session | Model |
|---|---|---|
| P1 | PostgreSQL implementation of the storage port: row lock, audit-row-last, cache epochs, token-cache bound; passes the contract suite unchanged | Opus |
| P2 | Single puller per site cluster (advisory lock, efficiency only), shared clock mark, enrolment refusing a non-empty database | Sonnet |
| P3 | Node join under K1 (or the option Andrei picks in A11.2): TPM import path, join command, node list | Opus |
| P4 | Anchor publication required on tier P (A11.6); synchronous-replication posture check (A11.5) | Sonnet |
| P5 | Two-process site cluster tests on PostgreSQL; database failover with loss | Opus; failover pending e2e VM |

### A11. Decisions for Andrei

1. **Trigger for the slice.** (a) Change the reopening trigger so that the A9 slice may be built
   now, on VMs, with no hardware claim and no customer statement, while tier P, the fleet UI and
   every claim stay behind the trigger. (b) Keep the trigger as written; nothing is built.
   **Recommendation: (a).** The slice settles the parts that are ours to prove (numbering,
   apply, lease) and costs one small interface if tier P never comes. The trigger text above is
   not edited by this amendment; Andrei changes it if he chooses (a).
2. **KEK on a site cluster.** (a) K1, one site KEK sealed on every node. (b) K2, one key per
   node with the DEK wrapped per node. **Recommendation: (a).** It keeps the checkpoint and
   evidence key derivations and the key set unchanged; K2 changes ADR-029 verification inputs
   for the same theft properties.
3. **A tier P site with no TPM.** (a) Allow K3 (external KMS or HSM at the site) for tier P
   only, which needs an ADR-117 amendment to D16 and D19.3 for tier P. (b) Keep D16 and D19.3:
   every node of a site cluster needs a TPM. **Recommendation: (a)**, for tier P only: a site
   with its own data centre is likely to run an HSM already; tier S stays TPM only.
   Until Andrei picks (a) and ADR-117 is amended, ADR-117 D19.3 (closed 2026-12-05) applies to
   every tier: a site with no TPM is refused.
4. **Audit durability on tier P.** (a) `strict` on every site, as "Site mode" says. (b) Allow
   `standard` on tier P. **Recommendation: (a).** Site reads cluster at start, where the
   difference matters least, and site mode should have one audit rule.
5. **Lossy failover of the site database.** (a) Keep C8: a regression is held until an operator
   at the centre re-admits; tier P documents synchronous replication as the way to avoid it.
   (b) Re-admit automatically when the site's chain hash matches the centre's record at the
   lower position. **Recommendation: (a).** A rollback and a lossy failover present the same
   evidence; (b) would also accept a rollback.
6. **Anchors on tier P.** (a) Enrolment of a tier P site refuses without
   `audit.anchor_publication.dir`. (b) Recommended in the guide only. **Recommendation: (a).**
   On PostgreSQL it is the only detector of a whole-trail rollback on the site itself.
