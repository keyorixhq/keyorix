# ADR review 1: lifecycle objects as state machines (2026-12)

Session FABLE-ADR-REVIEW-1. Documents and one checking script only. No production code,
no ADR and no test was changed, and nothing was fuzzed or run against a server.

## Result in short

- 17 lifecycle objects were written as transition tables from the ADR text: 144 transitions,
  97 backed by a verbatim ADR quote, 47 marked INFERRED (hypotheses, not ADR claims).
- 42 findings: 10 contradictions (A), 16 missing states (B), 10 missing event orders (C),
  6 stale sentences (D). All 72 quotes are checked mechanically against the ADR files.
- The largest single result is an absence: **no ADR in `docs/` defines a session or an
  impersonation session** (B-01). 16 of the 32 transitions of those two objects are INFERRED.
- The checker reports four trap states and two nondeterministic creations (section 6) and
  27 cross-object lines where one object changes state and the ADRs do not say what happens
  to the objects that depend on it.
- Retrospective test: of five past fixes, the method would have pointed at **0 fully, 1 partly,
  4 not at all** (section 9). It finds what the text leaves open; it does not find what the
  implementation does between two sentences.
- 15 decisions are listed for Andrei in section 8.

## 1. Method

1. Read the ten ADRs in full, plus the cited ADRs for each rule relied on (section 2).
2. For each lifecycle object, write every transition the text states as one row:
   `from, event, guard, to, effects, source, quote`. A row whose transition is needed to make
   the object usable but is not stated gets the source `INFERRED` and a one-line reason in
   the quote column. INFERRED rows are never counted as ADR claims.
3. Run `scripts/adr-review/sm-check.py` over the tables. It checks each quote verbatim (after
   removing Markdown emphasis and normalising white space) under the ADR heading named in
   `source`, refuses quotes longer than 25 words, and reports unreachable states, dead ends,
   traps, nondeterminism, empty state x event cells and cross-object rules.
4. Read the checker output and the tables side by side and write the findings (section 4).
   A finding without a verbatim quote was dropped. Where the text does not state an order of
   events, the finding is a question of type C; no order was invented.
5. For type D only, read the code to decide whether the sentence is stale or still true.

Event names follow the learner's alphabet in `docs/fuzzing/auth-fsm-learn.md`
(`login-ok login-bad mfa-ok mfa-fail refresh logout impersonate restore forced-reset
change-password pat-create pat-revoke use-pat`), its replay extras (`cache-expire list-tokens
suspend`) and the temporal harness extras (`clock-4m clock-6m clock-25h other-login use-other
use-old-session suspend-bob`). An event outside these sets is named in the column
`missing_events`, and the sequence says `NOT EXPRESSIBLE`.

Open questions that already exist in the temporal question list are cross-referenced in the
column `known_as` (AQ-030-01, AQ-112-01, AQ-IMP-01) and are not claimed as new.

## 2. ADRs read

| ADR | file | read |
|---|---|---|
| ADR-027 | `docs/adr-027-personal-access-tokens.md` | in full |
| ADR-029 | `docs/adr-029-audit-log-tamper-evidence.md` | in full, with amendments |
| ADR-030 | `docs/adr-030-machine-token-authentication.md` | in full |
| ADR-034 | `docs/adr-034-mfa-totp.md` | in full |
| ADR-036 | `docs/adr-036-webauthn-passkeys.md` | in full, with the addendum |
| ADR-037 | `docs/adr-037-per-project-mfa-policy.md` | in full, with the amendment |
| ADR-042 | `docs/adr-042-pat-permission-scoping.md` | in full, with PAT-GUARD-1 to 3 |
| ADR-063 | `docs/adr-063-saml-sso.md` | in full |
| ADR-066 | `docs/adr-066-token-ip-allowlist.md` | in full |
| sessions and impersonation | none | **no such ADR exists in `docs/`**; see B-01 |
| ADR-028 (cited) | `docs/adr-028-credential-delivery.md` | Part A, D, E |
| ADR-031 (cited) | `docs/adr-031-oidc-federation.md` | lifecycle sentences |
| ADR-102 (cited) | `docs/adr-102-system-write-blast-radius.md` | account-state sentences |
| ADR-112 (cited) | `docs/adr-112-secure-by-default-baseline.md` | section 3, Amendment 9 |

ADR-021 to ADR-025 are cited by number in the ADRs above (permission tiers, membership,
machine identities, invitations, local accounts) and have no file in `docs/`. The tables for
user account, machine identity, invitation and membership therefore hold only what the ADRs in
`docs/` say about those objects, and the rest of each table is INFERRED.

Context read, not treated as ADR text: `docs/fuzzing/auth-fsm-learn.md`,
`docs/adr-conformance-enforced.d/`, `server/http/auth_fsm_intended_test.go`,
`docs/saml-sso-design.md`.

## 3. Objects and tables

| object | table | transitions | ADR-quoted | INFERRED |
|---|---|---|---|---|
| user account | `sm/user-account.tsv` | 10 | 7 | 3 |
| personal access token | `sm/pat.tsv` | 15 | 12 | 3 |
| machine token | `sm/machine-token.tsv` | 13 | 11 | 2 |
| machine identity | `sm/machine-identity.tsv` | 5 | 2 | 3 |
| session | `sm/session.tsv` | 26 | 15 | 11 |
| impersonation session | `sm/impersonation-session.tsv` | 6 | 1 | 5 |
| MFA enrolment | `sm/mfa-enrolment.tsv` | 7 | 5 | 2 |
| MFA challenge | `sm/mfa-challenge.tsv` | 8 | 6 | 2 |
| WebAuthn credential | `sm/webauthn-credential.tsv` | 8 | 7 | 1 |
| WebAuthn ceremony | `sm/webauthn-ceremony.tsv` | 6 | 5 | 1 |
| federated identity (SAML/OIDC) | `sm/federated-identity.tsv` | 3 | 1 | 2 |
| SSO login state | `sm/sso-login-state.tsv` | 8 | 6 | 2 |
| setup token | `sm/setup-token.tsv` | 8 | 7 | 1 |
| invitation | `sm/invitation.tsv` | 4 | 2 | 2 |
| project membership | `sm/membership.tsv` | 3 | 1 | 2 |
| project MFA policy | `sm/project-mfa-policy.tsv` | 6 | 5 | 1 |
| secret version | `sm/secret-version.tsv` | 8 | 4 | 4 |
| total | 17 tables, `sm/_cross.tsv` with 16 rules | 144 | 97 | 47 |

Added beyond the list in the brief, because the ADRs define them as objects with their own
states: machine identity, WebAuthn ceremony, SSO login state, setup token, project MFA policy.

Table format: tab separated, header `from event guard to effects source quote`. Lines starting
with `#object:`, `#terminal:` and `#events-extra:` are directives. `[*]` is the pseudo-state
before creation. A guard is a list of atoms joined by ` & ` (`name`, `!name`, `key=value`).
`#events-extra:` lists events that can reach the object and for which no row exists; they
are the columns of the empty-cell report. Those columns were chosen by the reviewer, so an
empty cell is a question, not a count of gaps.

## 4. Findings

Types: A contradiction (both quotes), B missing state, C missing order (a question), D stale
(code was read only to decide stale or live). Machine-readable copy with the same rows:
`docs/adr-review/2026-12-adr-review-1.tsv`. All quotes are verbatim and at most 25 words.

Index, per ADR and then across ADRs:

- ADR-027: B-03, D-06
- ADR-028: A-04, C-09
- ADR-029: A-08, B-15, D-03, D-04
- ADR-030: A-01, B-04
- ADR-034: B-06
- ADR-036: A-07, B-05
- ADR-037: A-06, B-16, C-10
- ADR-042: B-02, B-10, C-07, C-08
- ADR-063: B-11, B-14, D-02
- ADR-112: D-05
- Across ADRs: A-02 (ADR-029, ADR-112), A-03 (ADR-029, ADR-112), A-05 (ADR-036, ADR-037), A-09 (ADR-027, ADR-037), A-10 (ADR-112, ADR-030), B-01 (ADR-042, ADR-034), B-07 (ADR-037, ADR-034), B-08 (ADR-102, ADR-028), B-09 (ADR-030, ADR-066), B-12 (ADR-066, ADR-042), B-13 (ADR-102, ADR-028), C-01 (ADR-036, ADR-034), C-02 (ADR-034, ADR-028), C-03 (ADR-034, ADR-112), C-04 (ADR-066, ADR-027), C-05 (ADR-112, ADR-027), C-06 (ADR-063, ADR-037), D-01 (ADR-066, ADR-042)

| id | type | quotes (ADR, section) | why it matters | event sequence | missing events | confidence |
|---|---|---|---|---|---|---|
| A-01 | A | ADR-030 §Credentials: "suspending/revoking the identity instantly disables all its tokens."<br>ADR-030 §Consequences: "the token cache TTL bounds the window" | "Instantly" and a window bounded by a cache TTL cannot both be the contract, and ADR-112 section 3 adds "revocation takes effect immediately"; a test needs one bound. | machine-token-issue > use-machine-token > machine-suspend > use-machine-token => deny at once, or allow until cache-expire? | machine-token-issue, use-machine-token, machine-suspend | high: both sentences are in the same ADR and name the same tokens (already open as AQ-030-01) |
| A-02 | A | ADR-029 §Consequences: "Audit emission is already asynchronous/best-effort and off the request hot path"<br>ADR-112 §3. The baseline: "A secret value is never returned before its audit record is committed" | The two sentences give opposite orders for a secret read and its audit row; the expected answer of a read while the audit log refuses rows depends on which one holds. | NOT EXPRESSIBLE: audit-outage > secret-read => read fails (ADR-112) or value returned (ADR-029)? | audit-outage, secret-read | high: the ADR-029 sentence is not marked as superseded and gives the reason for a latency claim |
| A-03 | A | ADR-029 §Serialization: "a failed append rolls the mutation back and fails the request"<br>ADR-112 §Amendment 9 / Decision: "A revoke, removal, suspension, lock, expiry, deletion, deactivation or logout commits, and its audit row is owed" | ADR-029 lists secret delete among the mutations that roll back; ADR-112 lists "deletion" among the operations that commit with the row owed. A secret delete is on both lists. | NOT EXPRESSIBLE: audit-outage > secret-delete => rolled back with an error, or committed with the row owed? | audit-outage, secret-delete | medium: ADR-112 may mean deletion of credentials only; the text does not narrow it |
| A-04 | A | ADR-028 §Part A: "they are two separate operations"<br>ADR-028 §Part D: "consumes the token, materializes the invitation/account in one transaction" | Whether consume and materialize are atomic decides if "token spent, nothing created" is a reachable state of an invitation or account setup. | NOT EXPRESSIBLE: setup-token-mint > setup-token-consume > materialize-fail => token consumed and no account or membership | setup-token-mint, setup-token-consume, materialize-fail | high: Part A carries a dated correction that says the old wording (still in Part D) was wrong |
| A-05 | A | ADR-036 §Addendum (2026-06-12): "Because the resulting session belongs to a `WebAuthnEnabled` user, it satisfies"<br>ADR-037 §Decision: "the session's own second factor decides, not the account's enrolment." | ADR-036 argues from the account's enrolment, which ADR-037 no longer accepts; no sentence says that a passwordless login stamps the session. | NOT EXPRESSIBLE: passkey-passwordless-ok > use-on-mfa-project => allow (ADR-036) or 403 (ADR-037 without a stamp)? | passkey-passwordless-ok, use-on-mfa-project | high: the amended rule names the stamp as the only thing that passes |
| A-06 | A | ADR-037 §Decision: "A session whose user already has TOTP or a passkey passes (their session is inherently second-factor-backed)."<br>ADR-037 §Decision: "An account that has TOTP or a passkey enrolled but signed in with a password alone (or whose session predates the flag) is still" | Two bullets of the same section answer differently for a session that predates the user's enrolment; the first is not marked as replaced. | login-ok > NOT EXPRESSIBLE: mfa-enroll > mfa-activate > use-on-mfa-project => 403 by the amendment, allow by the older bullet | mfa-enroll, mfa-activate, use-on-mfa-project | high: the amendment says "decides, not the account's enrolment" directly under the older sentence |
| A-07 | A | ADR-036 §Security properties: "no second factor can be completed without first passing the password step."<br>ADR-036 §Addendum (2026-06-12): "alone can mint a session, no password." | The property list still makes the password step a precondition of every passkey assertion; rules that rely on "the password step came first" (lockout count, account-state gate) need a second home for the passwordless login. | NOT EXPRESSIBLE: passkey-passwordless-ok => session without login-ok | passkey-passwordless-ok | medium: the addendum is later and explicit, but the earlier property is unchanged |
| A-08 | A | ADR-029 §Consequences: "so a truncation is never silently re-baselined away"<br>ADR-029 §Consequences: "the fresh checkpoint blesses the shortened chain" | An absolute "never" and a stated case where it happens sit in the same list; a check written from the first sentence would be wrong. | NOT EXPRESSIBLE: audit-checkpoint events are outside the alphabet | audit-checkpoint-write, audit-truncate | medium: the ADR itself calls the second case a residual, so this is wording that needs a scope, not two designs |
| A-09 | A | ADR-027 §Middleware integration: "**Both produce an identical `UserContext`**"<br>ADR-037 §Decision: "non-interactive credentials (PAT / machine token / OIDC) are **exempt**" | Later rules treat a PAT and a session differently (exempt from project MFA, refused operations for a restricted PAT), which an identical context cannot carry. | login-ok > pat-create > use-pat on an MFA-required project => allow; the same request with the session => 403 | use-on-mfa-project | medium: ADR-027 has update notes for ADR-042 in other sections but not on this sentence |
| A-10 | A | ADR-112 §3. The baseline: "Short default session lifetime; short-lived machine tokens; revocation takes effect immediately (#G18)."<br>ADR-030 §Credentials: "`expires_at` (nullable = non-expiring)" | The baseline promises short-lived machine tokens while the credential model allows one that never expires; neither text says which is the default or the limit. | NOT EXPRESSIBLE: machine-token-issue (no expiry) > clock-25h > use-machine-token => allow? | machine-token-issue, use-machine-token | medium: "short-lived" may be meant as a default that an operator can lift; the text does not say |
| B-01 | B | ADR-042 §PAT-GUARD-3: "creation, ending impersonation, marking notifications read"<br>ADR-034 §Decision: "`models.Session` always means *fully authenticated*" | No ADR in docs/ defines the session or the impersonation session (states, lifetime, what ends them); these two sentences are all the ten ADRs say about what they are. | login-ok > impersonate > forced-reset > use-old-session => ?; login-ok > impersonate > suspend > restore => ? | none | high: searched all of docs/adr-*.md for a defining ADR; none (already open as AQ-IMP-01, AQ-112-01) |
| B-02 | B | ADR-042 §PAT-GUARD-3: "revoking the owner's own PATs (one, or all expired ones)" | A PAT has an expiry field and ADR-042 speaks of expired PATs, but no sentence says that an expired PAT is refused, when it flips, or whether expiry is audited. | pat-create > clock-25h > use-pat => deny? (needs a PAT created with a lifetime shorter than the clock step) | pat-expire | high: read ADR-027, 042 and 066 in full; the word appears only in this list of allowed operations |
| B-03 | B | ADR-027 §Middleware integration: "Because a PAT resolves to its owner's identity" | No ADR among the ten says what happens to a PAT when its owner is suspended, deprovisioned or made to reset the password; the checker finds every such cell empty. | pat-create > suspend > use-pat => ?; pat-create > forced-reset > use-pat => ? | none | high: empty cells pat x owner-suspended, owner-forced-reset, owner-deleted |
| B-04 | B | ADR-030 §Consequences: "Suspending/revoking a machine identity disables all its tokens immediately" | Tokens are "disabled" by the identity's state, not revoked; no sentence says whether they work again when a suspended identity is made active. | NOT EXPRESSIBLE: machine-token-issue > machine-suspend > machine-reactivate > use-machine-token => allow? | machine-token-issue, machine-suspend, machine-reactivate, use-machine-token | medium: the lifecycle of the identity is in ADR-023, which has no file in docs/ |
| B-05 | B | ADR-036 §Decision: "the login is rejected and the credential disabled outright, not just logged"<br>ADR-036 §Decision: "removing the last one disables WebAuthn for the account." | A disabled credential has no stated way out (re-enable, delete), and nothing says whether disabling the only passkey clears the account flag as removal does; the checker reports the state as a trap. | NOT EXPRESSIBLE: passkey-register > passkey-clone-signal > login-ok > passkey-login-ok => ? (account still marked as having a passkey) | passkey-register, passkey-clone-signal, passkey-login-ok | medium: "disabled" appears once in the ADR and is never used again |
| B-06 | B | ADR-034 §Decision: "`POST /auth/mfa/enroll` generates a secret" | A pending enrolment has no lifetime, and enrolling again while pending or while enabled is not described (new secret, old one kept, refused). | NOT EXPRESSIBLE: mfa-enroll > mfa-enroll > mfa-activate (code from the first secret) => ? | mfa-enroll, mfa-activate | medium: empty cells mfa-enrolment pending x mfa-enroll and enabled x mfa-enroll |
| B-07 | B | ADR-037 §Decision: "The login that verified a second factor stamps `sessions.second_factor` (schema epoch 13) and only that stamp passes"<br>ADR-034 §Decision: "`POST /auth/mfa/disable` requires a current code or the password." | The stamp belongs to the session, so a stamped session keeps passing after the user turns the factor off or removes the last passkey; no sentence says whether that is intended. | login-ok > mfa-ok > NOT EXPRESSIBLE: mfa-disable > use-on-mfa-project => allow? | mfa-disable, passkey-delete, use-on-mfa-project | medium: follows from the amended rule; the ADR is silent on factor removal |
| B-08 | B | ADR-102 §A second instance: "blocks only the recognized `suspended`/`deprovisioned` states"<br>ADR-028 §Part E: "the account is forced into `password_reset_required` (ADR-025 account state)" | Three account states are used by public ADRs but the ADR that defines them has no file in docs/; no public sentence gives a way out of suspended or deprovisioned (the checker reports both as traps). | suspend > NOT EXPRESSIBLE: unsuspend > login-ok => ? | unsuspend, deprovision | high: ADR-021 to ADR-025 are cited by number and have no file in docs/ |
| B-09 | B | ADR-030 §Machine-token authentication: "a lifecycle state machine"<br>ADR-066 §Consequences: "A natural follow-up is the same allowlist on machine-identity tokens (ADR-023)" | The machine identity's states and transitions are relied on ("in state active", suspended, revoked) and defined in an ADR with no file in docs/. | NOT EXPRESSIBLE: machine-suspend, machine-revoke, machine-reactivate | machine-suspend, machine-revoke, machine-reactivate | high: same check as B-08 |
| B-10 | B | ADR-042 §PAT-GUARD-1: "a restricted PAT cannot create a PAT"<br>ADR-042 §machine tokens have a mint-time ceiling only: "A machine credential records no issuer" | Only a restricted PAT is refused, so an unrestricted PAT may create another; the ADRs say for machine tokens that no issuer is kept, and say nothing for a PAT created with a PAT. | pat-create > pat-create (authenticated with the first PAT) > pat-revoke (first) > use-pat (second) => ? | pat-create authenticated with a PAT | medium: the creation path is inferred from the wording of the refusal |
| B-11 | B | ADR-063 §Decision: "`InResponseTo` matching, and one-time-use replay protection"<br>ADR-063 §Decision: "(it loses `InResponseTo`); opt-in per provider only." | The stored login attempt has no stated lifetime, and for the IdP-initiated case one-time use has no stated place to be remembered once InResponseTo is gone. | NOT EXPRESSIBLE: idp-initiated-assertion > idp-initiated-assertion (same assertion) => refuse? | sso-login-begin, sso-assertion-ok, idp-initiated-assertion | medium: the design document the Status section links to was not treated as ADR text |
| B-12 | B | ADR-066 §Decision: "CIDRs are validated at creation; an invalid block is rejected."<br>ADR-042 §Decision: "token's scope is immutable after creation (to change it, revoke and re-mint)" | ADR-042 fixes the scope at creation; ADR-066 does not say whether the address list can be changed later, so the cell pat x edit-allowlist has no answer. | NOT EXPRESSIBLE: pat-create (with allowlist) > pat-edit-allowlist => refuse? | pat-edit-allowlist, source-address change | low: "at creation" suggests no later edit, but does not say it |
| B-13 | B | ADR-102 §A second instance: "which itself gates only on `AccountLoginBlocked`"<br>ADR-028 §Part A: "Minting a new token for the same subject+purpose supersedes any prior `active` one (`active → superseded`)." | ADR-028 has no rule for a setup token whose subject becomes suspended or deprovisioned after the token is minted; ADR-102 shows the order matters. | NOT EXPRESSIBLE: setup-token-mint > suspend > setup-token-consume => refuse? | setup-token-mint, setup-token-consume | medium: the gate is named in ADR-102, not in ADR-028 |
| B-14 | B | ADR-063 §Consequences: "same sessions, JIT provisioning, group→role mapping, audit, and per-project MFA as OIDC" | The link between an IdP subject and the local user has no states: nothing in the ten ADRs says what an IdP-side removal or group change does to local sessions and PATs. | NOT EXPRESSIBLE: sso-assertion-ok > pat-create > idp-user-removed > use-pat => ? | sso-assertion-ok, idp-user-removed | low: SCIM and OIDC ADRs outside the ten were not read; they may answer it |
| B-15 | B | ADR-029 §Serialization: "so the change and its row commit together or not at all" | The ten ADRs name the operations on a secret (create, update, rotate, rollback, delete) and their audit order, but no version states; the secret-version table is INFERRED except for the audit rules. | NOT EXPRESSIBLE: secret events are outside the alphabet | secret-create, secret-read, secret-rotate, secret-rollback, secret-delete | low: an ADR outside the ten may define versions; none of the ten cites one for it |
| B-16 | B | ADR-037 §Context: "confined to the enrolment endpoints"<br>ADR-037 §Decision: "only that stamp passes" | A session that enrols a factor from inside confinement is not stamped (only a login stamps), so it leaves confinement and is still refused on an MFA-required project; the state "enrolled in this session" is not described. | login-ok > NOT EXPRESSIBLE: mfa-enroll > mfa-activate > use-on-mfa-project => 403 until a new login? | mfa-enroll, mfa-activate, use-on-mfa-project | medium: follows from two quoted rules; the combined case is not written down |
| C-01 | C | ADR-036 §Addendum (2026-06-12): "The account-state gate (`AccountLoginBlocked`) is enforced here, since there is no password step to gate a suspended account."<br>ADR-034 §Decision: "consumes the single-use, 5-minute, hashed challenge, verifies the TOTP (or a recovery) code, and only then mints the session" | The text places the account-state gate at the password step. It does not say whether the second step checks it again when the account is suspended in between. | login-ok > suspend > mfa-ok => session or refusal? | none | high: the order is expressible with the replay alphabet and no sentence answers it |
| C-02 | C | ADR-034 §Decision: "consumes the single-use, 5-minute, hashed challenge"<br>ADR-028 §Part A: "Minting a new token for the same subject+purpose supersedes any prior `active` one" | A setup token is superseded by a newer one; for the login challenge no sentence says whether a second password step cancels the first challenge. | login-ok > other-login (same user) > mfa-ok with the first challenge => ? | a second challenge handle for the same user | medium: the question is by analogy with ADR-028; ADR-034 is silent |
| C-03 | C | ADR-034 §Consequences: "a wrong code burns the challenge and the user re-authenticates"<br>ADR-112 §Amendment 9 / Decision: "the answer is the wrong-credential answer in status, body and lockout count" | ADR-112 speaks of a lockout count for a refused TOTP login during an audit outage; ADR-034 does not say that a wrong code counts towards a lock in normal operation. | login-ok > mfa-fail > login-ok > mfa-fail > ... => lock after N? | none | medium: the count is implied by ADR-112, never stated by ADR-034 |
| C-04 | C | ADR-066 §Decision: "otherwise it is denied with `403`"<br>ADR-027 §Revocation latency: "a revoked PAT is denied on the very next request regardless of the cache's TTL" | For a PAT that is both revoked (or expired) and used from an address outside its list, the order of the two checks decides the answer code, and no text gives it. | pat-create (with allowlist) > pat-revoke > NOT EXPRESSIBLE: use-pat from another address => 401 or 403? | source-address change | low: an order question only; either order refuses |
| C-05 | C | ADR-112 §Amendment 9 / Decision: "refresh-token reuse, logout, and a user's own password change are owed"<br>ADR-027 §Middleware integration: "Because a PAT resolves to its owner's identity" | ADR-112 implies a password change revokes a session family; no ADR among the ten says which sessions that is, or whether the owner's PATs survive the change. | login-ok > other-login > change-password > use-other => ?; pat-create > change-password > use-pat => ? | none | medium: expressible in the temporal alphabet; the texts are silent on the PAT half |
| C-06 | C | ADR-063 §Consequences: "same sessions, JIT provisioning, group→role mapping, audit, and per-project MFA as OIDC"<br>ADR-037 §Decision: "only that stamp passes" | No sentence says whether a session issued after an IdP assertion carries the second-factor stamp; the checker reports the creation as nondeterministic. | NOT EXPRESSIBLE: sso-assertion-ok > use-on-mfa-project => allow or 403? | sso-assertion-ok, use-on-mfa-project | medium: ADR-037 lists OIDC among non-interactive credentials, which reads as machine OIDC, not human SSO |
| C-07 | C | ADR-042 §PAT-GUARD-2: "**Revoking the owner's own tokens and sessions stays allowed for a restricted PAT.**"<br>ADR-042 §PAT-GUARD-3: "creation, ending impersonation, marking notifications read" | If an impersonation session counts as one of the owner's sessions, one sentence lets a restricted PAT end it and the other refuses; without a definition (B-01) the order has no answer. | login-ok > impersonate > NOT EXPRESSIBLE: session-revoke of that session with the admin's restricted PAT => ? | restricted-PAT mint, session-revoke | medium: depends on B-01 |
| C-08 | C | ADR-042 §PAT-GUARD-3: "the owner opens it from a session and a restricted PAT then reads under it" | The step-up grant is opened from a session and belongs to the user; no sentence says whether it ends with that session. | login-ok > NOT EXPRESSIBLE: step-up > logout > use-pat (step-up read) => ? | step-up grant, step-up read | medium: the grant's lifetime is defined outside the ten ADRs, if at all |
| C-09 | C | ADR-028 §Part A: "the failure mode is a consumed-but-not-materialized token" | After a spent token with no effect applied, the text does not say who may mint the next one or whether the invitation is still pending. | NOT EXPRESSIBLE: setup-token-consume > materialize-fail > setup-token-mint => by whom, and is the invitation still pending? | setup-token-consume, materialize-fail, setup-token-mint | medium: follows from A-04 |
| C-10 | C | ADR-037 §Decision: "The login that verified a second factor stamps `sessions.second_factor` (schema epoch 13) and only that stamp passes" | Only "the login" stamps; no sentence says whether the stamp is carried over when the session token is rotated by a refresh. | login-ok > mfa-ok > refresh > use-on-mfa-project => allow? | use-on-mfa-project | medium: refresh is in the alphabet; no ADR in docs/ describes it (B-01) |
| D-01 | D | ADR-066 §Consequences: "The column is added by AutoMigrate; existing rows decode to "no restriction"."<br>ADR-042 §Decision: "(never a full `AutoMigrate` on the live table" | STALE: internal/storage/migrate_auth.go adds PAT columns one by one with AddColumn, as ADR-042 says; the ADR-066 sentence describes the mechanism ADR-042 rules out. | none (schema migration) | none | high: checked in code |
| D-02 | D | ADR-063 §Status: "Accepted (design). Implementation phased" | STALE: server/http/router.go registers the SAML metadata, login and assertion routes, so the status no longer tells a reader which parts of the decision are in force. | none | none | medium: the routes exist; which phases are complete was not established from the ADR |
| D-03 | D | ADR-029 §Amendment: : "No code changes with this amendment."<br>ADR-029 §Amendment: : "Built 2026-12-23 (AUDIT-HASH-V3-1" | STALE: the same paragraph says the amendment is built and that it changes no code; both named files exist. | none | none | high: checked in code |
| D-04 | D | ADR-029 §Consequences: "Re-anchoring the head to an external notary is a future enhancement."<br>ADR-029 §Which checkpoint fields: "external-notary columns `anchor_token`, `anchored_at`, `anchor_provider`" | STALE: the anchor columns exist in the model and in the verifier, so the notary is no longer a future item. | none | none | high: checked in code |
| D-05 | D | ADR-112 §Amendment 9 / What is on main: "Not yet: session-family revoke on reuse, logout, own password change." | PARTLY STALE: the reuse revoke takes the owed path in internal/core/auth.go; logout and own password change still write their row after the commit, so for those two the sentence is live. | refresh > use-old-session (reuse) ; logout ; change-password | audit-outage | medium: read the three code paths; no test run |
| D-06 | D | ADR-027 §Revocation latency: "only the latency claim below it needs updating." | STALE wording: nothing follows the sentence in that section, so "below it" points at text that is no longer there; a reader cannot tell which claim was meant. | none | none | medium: read the section in full |

## 5. State diagrams

Generated from the tables with `sm-check.py --mermaid docs/adr-review/sm`. Refused creations
(`[*]` to `[*]`) are in the tables and not in the diagrams. `(inferred)` marks a transition
with no ADR sentence.

### federated-identity

```mermaid
stateDiagram-v2
    [*] --> linked: sso-assertion-ok [user=unknown]
    linked --> linked: sso-assertion-ok (inferred)
    linked --> unlinked: idp-user-removed (inferred)
```

### impersonation-session

```mermaid
stateDiagram-v2
    [*] --> active: impersonate (inferred)
    active --> ended: restore [caller=session] (inferred)
    active --> active: restore [caller=restricted-pat]
    active --> ended: imp-expire (inferred)
    active --> active: refresh (inferred)
    active --> ended: logout (inferred)
    ended --> [*]
```

### invitation

```mermaid
stateDiagram-v2
    [*] --> pending: invitation-create (inferred)
    pending --> accepted: invitation-accept [setup-token=active]
    pending --> expired: invitation-expire
    pending --> revoked: invitation-revoke (inferred)
    accepted --> [*]
    expired --> [*]
    revoked --> [*]
```

### machine-identity

```mermaid
stateDiagram-v2
    [*] --> active: machine-create (inferred)
    active --> suspended: machine-suspend
    active --> revoked: machine-revoke
    suspended --> active: machine-reactivate (inferred)
    suspended --> revoked: machine-revoke (inferred)
    revoked --> [*]
```

### machine-token

```mermaid
stateDiagram-v2
    [*] --> active: machine-token-issue [machine=active]
    active --> active: use-machine-token
    active --> active: issuer-demoted
    active --> revoked: machine-token-revoke
    active --> expired: machine-token-expire [expires-at-set]
    active --> disabled: machine-suspend
    active --> disabled: machine-revoke
    disabled --> disabled: use-machine-token
    disabled --> active: machine-reactivate (inferred)
    disabled --> revoked: machine-token-revoke (inferred)
    expired --> expired: use-machine-token
    revoked --> revoked: use-machine-token
    expired --> [*]
    revoked --> [*]
```

### membership

```mermaid
stateDiagram-v2
    [*] --> active: membership-grant (inferred)
    active --> removed: membership-remove
    removed --> active: membership-grant (inferred)
```

### mfa-challenge

```mermaid
stateDiagram-v2
    [*] --> pending: login-ok [second-factor=enrolled]
    pending --> consumed: mfa-ok
    pending --> consumed: mfa-fail
    pending --> expired: clock-6m
    pending --> pending: passkey-login-begin
    pending --> consumed: passkey-login-ok
    consumed --> consumed: mfa-ok (inferred)
    expired --> expired: mfa-ok (inferred)
    consumed --> [*]
    expired --> [*]
```

### mfa-enrolment

```mermaid
stateDiagram-v2
    [*] --> pending: mfa-enroll [encryptor=available]
    pending --> enabled: mfa-activate [code=ok]
    pending --> pending: mfa-activate [code=bad] (inferred)
    enabled --> off: mfa-disable
    enabled --> enabled: recovery-use
    off --> pending: mfa-enroll (inferred)
```

### pat

```mermaid
stateDiagram-v2
    [*] --> active: pat-create [caller=session & cidr=valid]
    [*] --> active: pat-create [caller=unrestricted-pat & cidr=valid] (inferred)
    active --> active: use-pat [owner-holds-permission]
    active --> active: use-pat [owner-lost-permission]
    active --> active: use-pat [owner-lost-ceiling]
    active --> active: use-pat [source-ip-outside-allowlist]
    active --> active: use-pat [outside-project-scope]
    active --> active: pat-edit-scope
    active --> revoked: pat-revoke
    active --> expired: pat-expire (inferred)
    expired --> expired: use-pat (inferred)
    expired --> revoked: pat-revoke
    revoked --> revoked: use-pat
    revoked --> [*]
```

### project-mfa-policy

```mermaid
stateDiagram-v2
    [*] --> off: project-create (inferred)
    off --> on: project-mfa-on
    on --> off: project-mfa-off
    on --> on: use-on-mfa-project [session-stamp=none]
    on --> on: use-on-mfa-project [session-stamp=present]
    on --> on: use-on-mfa-project [credential=non-interactive]
```

### secret-version

```mermaid
stateDiagram-v2
    [*] --> current: secret-create [audit-append=ok]
    current --> current: secret-read [audit-row=committed]
    current --> current: secret-read [audit-row=failed]
    current --> superseded: secret-rotate (inferred)
    superseded --> superseded: secret-read (inferred)
    current --> deleted: secret-delete (inferred)
    superseded --> deleted: secret-delete (inferred)
    deleted --> [*]
```

### session

```mermaid
stateDiagram-v2
    [*] --> active_1f: login-ok [second-factor=none & require-mfa=off]
    [*] --> confined: login-ok [second-factor=none & require-mfa=on]
    [*] --> active_2f: mfa-ok
    [*] --> active_2f: passkey-passwordless-ok (inferred)
    [*] --> active_1f: passkey-passwordless-ok (inferred)
    [*] --> active_1f: sso-assertion-ok (inferred)
    [*] --> active_2f: sso-assertion-ok (inferred)
    confined --> active_1f: mfa-enrolled (inferred)
    active_1f --> active_1f: use-on-mfa-project
    active_2f --> active_2f: use-on-mfa-project
    active_1f --> active_1f: refresh (inferred)
    active_2f --> active_2f: refresh (inferred)
    active_1f --> ended: refresh-reuse
    active_2f --> ended: refresh-reuse
    active_1f --> ended: logout
    active_2f --> ended: logout
    confined --> ended: logout
    active_1f --> ended: session-revoke
    active_2f --> ended: session-revoke
    active_1f --> ended: session-expire
    active_2f --> ended: session-expire
    active_1f --> active_1f: change-password [session=current] (inferred)
    active_1f --> ended: change-password [session=other] (inferred)
    active_2f --> active_2f: change-password [session=current] (inferred)
    active_2f --> ended: change-password [session=other] (inferred)
    ended --> [*]
```

### setup-token

```mermaid
stateDiagram-v2
    [*] --> active: setup-token-mint
    active --> consumed: setup-token-consume
    active --> superseded: setup-token-mint [same-purpose-and-subject]
    active --> expired: clock-25h
    consumed --> consumed: setup-token-consume
    consumed --> consumed: materialize-fail
    expired --> expired: setup-token-consume (inferred)
    superseded --> superseded: setup-token-consume
    consumed --> [*]
    expired --> [*]
    superseded --> [*]
```

### sso-login-state

```mermaid
stateDiagram-v2
    [*] --> pending: sso-login-begin
    pending --> consumed: sso-assertion-ok [in-response-to=match]
    pending --> pending: sso-assertion-ok [in-response-to=mismatch]
    pending --> expired: sso-state-expire (inferred)
    consumed --> consumed: sso-assertion-ok
    expired --> expired: sso-assertion-ok (inferred)
    consumed --> [*]
    expired --> [*]
```

### user-account

```mermaid
stateDiagram-v2
    [*] --> password_reset_required: account-create [initial-password=admin-set]
    [*] --> active: account-create [initial-password=none] (inferred)
    active --> password_reset_required: password-expire
    password_reset_required --> active: change-password (inferred)
    active --> suspended: suspend
    active --> deprovisioned: deprovision
    suspended --> suspended: login-ok
    suspended --> suspended: passkey-passwordless-ok
    deprovisioned --> deprovisioned: login-ok
    suspended --> deprovisioned: deprovision (inferred)
```

### webauthn-ceremony

```mermaid
stateDiagram-v2
    [*] --> pending: passkey-ceremony-begin
    pending --> consumed: passkey-ceremony-finish [owner=same]
    pending --> pending: passkey-ceremony-finish [owner=other]
    pending --> expired: clock-6m
    consumed --> consumed: passkey-ceremony-finish
    expired --> expired: passkey-ceremony-finish (inferred)
    consumed --> [*]
    expired --> [*]
```

### webauthn-credential

```mermaid
stateDiagram-v2
    [*] --> registered: passkey-register [relying-party=configured & authenticator=new]
    registered --> registered: passkey-login-ok
    registered --> disabled: passkey-clone-signal
    registered --> removed: passkey-delete [last=no]
    registered --> removed: passkey-delete [last=yes]
    disabled --> disabled: passkey-login-ok (inferred)
    removed --> [*]
```

## 6. Checker output

`python3 scripts/adr-review/sm-check.py docs/adr-review/sm`, verbatim:

```text
sm-check: read docs/adr-review/sm/_cross.tsv: 16 cross-object rules
sm-check: read docs/adr-review/sm/federated-identity.tsv: object federated-identity, 3 transitions
sm-check: read docs/adr-review/sm/impersonation-session.tsv: object impersonation-session, 6 transitions
sm-check: read docs/adr-review/sm/invitation.tsv: object invitation, 4 transitions
sm-check: read docs/adr-review/sm/machine-identity.tsv: object machine-identity, 5 transitions
sm-check: read docs/adr-review/sm/machine-token.tsv: object machine-token, 13 transitions
sm-check: read docs/adr-review/sm/membership.tsv: object membership, 3 transitions
sm-check: read docs/adr-review/sm/mfa-challenge.tsv: object mfa-challenge, 8 transitions
sm-check: read docs/adr-review/sm/mfa-enrolment.tsv: object mfa-enrolment, 7 transitions
sm-check: read docs/adr-review/sm/pat.tsv: object pat, 15 transitions
sm-check: read docs/adr-review/sm/project-mfa-policy.tsv: object project-mfa-policy, 6 transitions
sm-check: read docs/adr-review/sm/secret-version.tsv: object secret-version, 8 transitions
sm-check: read docs/adr-review/sm/session.tsv: object session, 26 transitions
sm-check: read docs/adr-review/sm/setup-token.tsv: object setup-token, 8 transitions
sm-check: read docs/adr-review/sm/sso-login-state.tsv: object sso-login-state, 8 transitions
sm-check: read docs/adr-review/sm/user-account.tsv: object user-account, 10 transitions
sm-check: read docs/adr-review/sm/webauthn-ceremony.tsv: object webauthn-ceremony, 6 transitions
sm-check: read docs/adr-review/sm/webauthn-credential.tsv: object webauthn-credential, 8 transitions

== federated-identity ==
states: linked, unlinked
terminal: (none declared)
events: sso-assertion-ok, idp-user-removed, idp-group-change, provider-disabled, local-password-set
transitions: 3 (ADR-quoted 1, INFERRED 2)
unreachable: none
dead ends: unlinked (no outgoing transition)
traps: unlinked
nondeterminism: none
empty cells: 8 of 10 in live states, 0 in terminal states
  linked: idp-group-change, provider-disabled, local-password-set
  unlinked: sso-assertion-ok, idp-user-removed, idp-group-change, provider-disabled, local-password-set

== impersonation-session ==
states: active, ended
terminal: ended
events: restore, imp-expire, refresh, logout, admin-suspended, admin-forced-reset, admin-demoted, target-suspended, target-promoted, pat-create, change-password
transitions: 6 (ADR-quoted 1, INFERRED 5)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 7 of 22 in live states, 11 in terminal states
  active: admin-suspended, admin-forced-reset, admin-demoted, target-suspended, target-promoted, pat-create, change-password
  (terminal) ended x restore, ended x imp-expire, ended x refresh, ended x logout, ended x admin-suspended, ended x admin-forced-reset, ended x admin-demoted, ended x target-suspended, ended x target-promoted, ended x pat-create, ended x change-password

== invitation ==
states: pending, accepted, expired, revoked
terminal: accepted, expired, revoked
events: invitation-accept, invitation-expire, invitation-revoke, inviter-demoted, inviter-suspended, invitation-resend
transitions: 4 (ADR-quoted 2, INFERRED 2)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 3 of 24 in live states, 18 in terminal states
  pending: inviter-demoted, inviter-suspended, invitation-resend
  (terminal) accepted x invitation-accept, accepted x invitation-expire, accepted x invitation-revoke, accepted x inviter-demoted, accepted x inviter-suspended, accepted x invitation-resend, expired x invitation-accept, expired x invitation-expire, expired x invitation-revoke, expired x inviter-demoted, expired x inviter-suspended, expired x invitation-resend, revoked x invitation-accept, revoked x invitation-expire, revoked x invitation-revoke, revoked x inviter-demoted, revoked x inviter-suspended, revoked x invitation-resend

== machine-identity ==
states: active, suspended, revoked
terminal: revoked
events: machine-suspend, machine-revoke, machine-reactivate, machine-expire, creator-suspended
transitions: 5 (ADR-quoted 2, INFERRED 3)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 6 of 15 in live states, 5 in terminal states
  active: machine-reactivate, machine-expire, creator-suspended
  suspended: machine-suspend, machine-expire, creator-suspended
  (terminal) revoked x machine-suspend, revoked x machine-revoke, revoked x machine-reactivate, revoked x machine-expire, revoked x creator-suspended

== machine-token ==
states: active, revoked, expired, disabled
terminal: expired, revoked
events: use-machine-token, issuer-demoted, machine-token-revoke, machine-token-expire, machine-suspend, machine-revoke, machine-reactivate, machine-expire
transitions: 13 (ADR-quoted 11, INFERRED 2)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 7 of 32 in live states, 14 in terminal states
  active: machine-reactivate, machine-expire
  disabled: issuer-demoted, machine-token-expire, machine-suspend, machine-revoke, machine-expire
  (terminal) revoked x issuer-demoted, revoked x machine-token-revoke, revoked x machine-token-expire, revoked x machine-suspend, revoked x machine-revoke, revoked x machine-reactivate, revoked x machine-expire, expired x issuer-demoted, expired x machine-token-revoke, expired x machine-token-expire, expired x machine-suspend, expired x machine-revoke, expired x machine-reactivate, expired x machine-expire

== membership ==
states: active, removed
terminal: (none declared)
events: membership-remove, membership-grant, role-change, project-delete, member-suspended
transitions: 3 (ADR-quoted 1, INFERRED 2)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 8 of 10 in live states, 0 in terminal states
  active: membership-grant, role-change, project-delete, member-suspended
  removed: membership-remove, role-change, project-delete, member-suspended

== mfa-challenge ==
states: pending, consumed, expired
terminal: consumed, expired
events: mfa-ok, mfa-fail, clock-6m, passkey-login-begin, passkey-login-ok, owner-suspended, passkey-clone-signal, login-ok, mfa-disable
transitions: 8 (ADR-quoted 6, INFERRED 2)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 4 of 27 in live states, 16 in terminal states
  pending: owner-suspended, passkey-clone-signal, login-ok, mfa-disable
  (terminal) consumed x mfa-fail, consumed x clock-6m, consumed x passkey-login-begin, consumed x passkey-login-ok, consumed x owner-suspended, consumed x passkey-clone-signal, consumed x login-ok, consumed x mfa-disable, expired x mfa-fail, expired x clock-6m, expired x passkey-login-begin, expired x passkey-login-ok, expired x owner-suspended, expired x passkey-clone-signal, expired x login-ok, expired x mfa-disable

== mfa-enrolment ==
states: pending, enabled, off
terminal: (none declared)
events: mfa-activate, mfa-disable, recovery-use, mfa-enroll, pending-abandon, recovery-exhausted, admin-mfa-reset, owner-suspended
transitions: 7 (ADR-quoted 5, INFERRED 2)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 20 of 24 in live states, 0 in terminal states
  pending: mfa-disable, recovery-use, mfa-enroll, pending-abandon, recovery-exhausted, admin-mfa-reset, owner-suspended
  enabled: mfa-activate, mfa-enroll, pending-abandon, recovery-exhausted, admin-mfa-reset, owner-suspended
  off: mfa-activate, mfa-disable, recovery-use, pending-abandon, recovery-exhausted, admin-mfa-reset, owner-suspended

== pat ==
states: active, revoked, expired
terminal: revoked
events: use-pat, pat-edit-scope, pat-revoke, pat-expire, owner-suspended, owner-unsuspended, owner-forced-reset, owner-deleted, parent-pat-revoked, scoped-project-deleted
transitions: 15 (ADR-quoted 12, INFERRED 3)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 14 of 30 in live states, 9 in terminal states
  active: owner-suspended, owner-unsuspended, owner-forced-reset, owner-deleted, parent-pat-revoked, scoped-project-deleted
  expired: pat-edit-scope, pat-expire, owner-suspended, owner-unsuspended, owner-forced-reset, owner-deleted, parent-pat-revoked, scoped-project-deleted
  (terminal) revoked x pat-edit-scope, revoked x pat-revoke, revoked x pat-expire, revoked x owner-suspended, revoked x owner-unsuspended, revoked x owner-forced-reset, revoked x owner-deleted, revoked x parent-pat-revoked, revoked x scoped-project-deleted

== project-mfa-policy ==
states: off, on
terminal: (none declared)
events: project-mfa-on, project-mfa-off, use-on-mfa-project, project-delete
transitions: 6 (ADR-quoted 5, INFERRED 1)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 5 of 8 in live states, 0 in terminal states
  off: project-mfa-off, use-on-mfa-project, project-delete
  on: project-mfa-on, project-delete

== secret-version ==
states: current, superseded, deleted
terminal: deleted
events: secret-read, secret-rotate, secret-delete, secret-rollback, version-expire, audit-outage
transitions: 8 (ADR-quoted 4, INFERRED 4)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 7 of 18 in live states, 6 in terminal states
  current: secret-rollback, version-expire, audit-outage
  superseded: secret-rotate, secret-rollback, version-expire, audit-outage
  (terminal) deleted x secret-read, deleted x secret-rotate, deleted x secret-delete, deleted x secret-rollback, deleted x version-expire, deleted x audit-outage

== session ==
states: active-1f, confined, active-2f, ended
terminal: ended
events: mfa-enrolled, use-on-mfa-project, refresh, refresh-reuse, logout, session-revoke, session-expire, change-password, owner-suspended, forced-reset, mfa-disable, passkey-delete, passkey-clone-signal, role-removed
transitions: 26 (ADR-quoted 15, INFERRED 11)
unreachable: none
dead ends: none
traps: none
nondeterminism: [*] + passkey-passwordless-ok: [(always)] -> active-2f and [(always)] -> active-1f (lines 11, 12)
nondeterminism: [*] + sso-assertion-ok: [(always)] -> active-1f and [(always)] -> active-2f (lines 13, 14)
empty cells: 26 of 56 in live states, 14 in terminal states
  active-1f: mfa-enrolled, owner-suspended, forced-reset, mfa-disable, passkey-delete, passkey-clone-signal, role-removed
  confined: use-on-mfa-project, refresh, refresh-reuse, session-revoke, session-expire, change-password, owner-suspended, forced-reset, mfa-disable, passkey-delete, passkey-clone-signal, role-removed
  active-2f: mfa-enrolled, owner-suspended, forced-reset, mfa-disable, passkey-delete, passkey-clone-signal, role-removed
  (terminal) ended x mfa-enrolled, ended x use-on-mfa-project, ended x refresh, ended x refresh-reuse, ended x logout, ended x session-revoke, ended x session-expire, ended x change-password, ended x owner-suspended, ended x forced-reset, ended x mfa-disable, ended x passkey-delete, ended x passkey-clone-signal, ended x role-removed

== setup-token ==
states: active, consumed, superseded, expired
terminal: consumed, expired, superseded
events: setup-token-consume, setup-token-mint, clock-25h, materialize-fail, subject-suspended, invitation-revoked
transitions: 8 (ADR-quoted 7, INFERRED 1)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 3 of 24 in live states, 14 in terminal states
  active: materialize-fail, subject-suspended, invitation-revoked
  (terminal) consumed x setup-token-mint, consumed x clock-25h, consumed x subject-suspended, consumed x invitation-revoked, superseded x setup-token-mint, superseded x clock-25h, superseded x materialize-fail, superseded x subject-suspended, superseded x invitation-revoked, expired x setup-token-mint, expired x clock-25h, expired x materialize-fail, expired x subject-suspended, expired x invitation-revoked

== sso-login-state ==
states: pending, consumed, expired
terminal: consumed, expired
events: sso-assertion-ok, sso-state-expire, provider-disabled, idp-initiated-assertion
transitions: 8 (ADR-quoted 6, INFERRED 2)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 2 of 12 in live states, 6 in terminal states
  pending: provider-disabled, idp-initiated-assertion
  (terminal) consumed x sso-state-expire, consumed x provider-disabled, consumed x idp-initiated-assertion, expired x sso-state-expire, expired x provider-disabled, expired x idp-initiated-assertion

== user-account ==
states: password_reset_required, active, suspended, deprovisioned
terminal: (none declared)
events: password-expire, change-password, suspend, deprovision, login-ok, passkey-passwordless-ok, unsuspend, reprovision, forced-reset, account-delete
transitions: 10 (ADR-quoted 7, INFERRED 3)
unreachable: none
dead ends: deprovisioned (only self loops)
traps: suspended, deprovisioned
nondeterminism: none
empty cells: 32 of 40 in live states, 0 in terminal states
  password_reset_required: password-expire, suspend, deprovision, login-ok, passkey-passwordless-ok, unsuspend, reprovision, forced-reset, account-delete
  active: change-password, login-ok, passkey-passwordless-ok, unsuspend, reprovision, forced-reset, account-delete
  suspended: password-expire, change-password, suspend, unsuspend, reprovision, forced-reset, account-delete
  deprovisioned: password-expire, change-password, suspend, deprovision, passkey-passwordless-ok, unsuspend, reprovision, forced-reset, account-delete

== webauthn-ceremony ==
states: pending, consumed, expired
terminal: consumed, expired
events: passkey-ceremony-finish, clock-6m
transitions: 6 (ADR-quoted 5, INFERRED 1)
unreachable: none
dead ends: none
traps: none
nondeterminism: none
empty cells: 0 of 6 in live states, 2 in terminal states
  (terminal) consumed x clock-6m, expired x clock-6m

== webauthn-credential ==
states: registered, disabled, removed
terminal: removed
events: passkey-login-ok, passkey-clone-signal, passkey-delete, passkey-reenable, webauthn-config-off, owner-suspended
transitions: 8 (ADR-quoted 7, INFERRED 1)
unreachable: none
dead ends: disabled (only self loops)
traps: disabled
nondeterminism: none
empty cells: 8 of 18 in live states, 6 in terminal states
  registered: passkey-reenable, webauthn-config-off, owner-suspended
  disabled: passkey-clone-signal, passkey-delete, passkey-reenable, webauthn-config-off, owner-suspended
  (terminal) removed x passkey-login-ok, removed x passkey-clone-signal, removed x passkey-delete, removed x passkey-reenable, removed x webauthn-config-off, removed x owner-suspended

== cross-object rules (16) ==
user-account.suspend -> pat.owner-suspended: pat state active has no transition on owner-suspended (_cross.tsv:4)
user-account.suspend -> pat.owner-suspended: pat state expired has no transition on owner-suspended (_cross.tsv:4)
user-account.suspend -> session.owner-suspended: session state active-1f has no transition on owner-suspended (_cross.tsv:5)
user-account.suspend -> session.owner-suspended: session state confined has no transition on owner-suspended (_cross.tsv:5)
user-account.suspend -> session.owner-suspended: session state active-2f has no transition on owner-suspended (_cross.tsv:5)
user-account.suspend -> impersonation-session.admin-suspended: impersonation-session state active has no transition on admin-suspended (_cross.tsv:6)
user-account.suspend -> impersonation-session.target-suspended: impersonation-session state active has no transition on target-suspended (_cross.tsv:7)
user-account.suspend -> mfa-challenge.owner-suspended: mfa-challenge state pending has no transition on owner-suspended (_cross.tsv:8)
user-account.suspend -> setup-token.subject-suspended: setup-token state active has no transition on subject-suspended (_cross.tsv:9)
user-account.password-expire -> session.forced-reset: session state active-1f has no transition on forced-reset (_cross.tsv:10)
user-account.password-expire -> session.forced-reset: session state active-2f has no transition on forced-reset (_cross.tsv:10)
user-account.password-expire -> impersonation-session.admin-forced-reset: impersonation-session state active has no transition on admin-forced-reset (_cross.tsv:11)
user-account.password-expire -> pat.owner-forced-reset: pat state active has no transition on owner-forced-reset (_cross.tsv:12)
user-account.password-expire -> pat.owner-forced-reset: pat state expired has no transition on owner-forced-reset (_cross.tsv:12)
mfa-enrolment.mfa-disable -> session.mfa-disable: session state confined has no transition on mfa-disable (_cross.tsv:13)
mfa-enrolment.mfa-disable -> session.mfa-disable: session state active-2f has no transition on mfa-disable (_cross.tsv:13)
webauthn-credential.passkey-delete -> session.passkey-delete: session state confined has no transition on passkey-delete (_cross.tsv:14)
webauthn-credential.passkey-delete -> session.passkey-delete: session state active-2f has no transition on passkey-delete (_cross.tsv:14)
webauthn-credential.passkey-clone-signal -> session.passkey-clone-signal: session state active-1f has no transition on passkey-clone-signal (_cross.tsv:15)
webauthn-credential.passkey-clone-signal -> session.passkey-clone-signal: session state confined has no transition on passkey-clone-signal (_cross.tsv:15)
webauthn-credential.passkey-clone-signal -> session.passkey-clone-signal: session state active-2f has no transition on passkey-clone-signal (_cross.tsv:15)
pat.pat-revoke -> pat.parent-pat-revoked: pat state active has no transition on parent-pat-revoked (_cross.tsv:16)
pat.pat-revoke -> pat.parent-pat-revoked: pat state expired has no transition on parent-pat-revoked (_cross.tsv:16)
federated-identity.idp-user-removed -> session.owner-suspended: session state active-1f has no transition on owner-suspended (_cross.tsv:17)
federated-identity.idp-user-removed -> session.owner-suspended: session state confined has no transition on owner-suspended (_cross.tsv:17)
federated-identity.idp-user-removed -> session.owner-suspended: session state active-2f has no transition on owner-suspended (_cross.tsv:17)

input errors: none
```

`python3 scripts/adr-review/sm-check.py --findings docs/adr-review/2026-12-adr-review-1.tsv`:

```text
findings: 42 rows, 72 quotes found verbatim under their headings
findings errors: none
```

Self test (`python3 scripts/adr-review/sm-check.py --self-test`), verbatim. It runs the
checker over a planted table with one defect of each kind, a clean table, a planted findings
table and the quote checker, and fails if a planted defect is not reported or a clean table is
reported:

```text
sm-check: self test: planted defects in scripts/adr-review/testdata/planted
sm-check: read scripts/adr-review/testdata/planted/_cross.tsv: 2 cross-object rules
sm-check: read scripts/adr-review/testdata/planted/owner.tsv: object owner, 2 transitions
sm-check: read scripts/adr-review/testdata/planted/planted.tsv: object planted, 20 transitions
sm-check: ok   planted table is well formed
sm-check: ok   unreachable state 'orphan' reported
sm-check: ok   dead end 'stuck' reported
sm-check: ok   self-loop-only state 'spin' reported as dead end
sm-check: ok   trap set {loop-a, loop-b} reported
sm-check: ok   state 'active' (reaches terminal) is not a trap
sm-check: ok   nondeterminism on active + use reported
sm-check: ok   disjoint guards on active + expire are not reported
sm-check: ok   same-target rows on active + suspend are not reported
sm-check: ok   empty cell loop-a x revoke reported
sm-check: ok   filled cell active x revoke is not reported
sm-check: ok   missing cross-object transition reported
sm-check: ok   INFERRED-only cross-object transition reported
sm-check: ok   cross rule naming an unknown object reported
sm-check: self test: clean table in scripts/adr-review/testdata/clean
sm-check: read scripts/adr-review/testdata/clean/_cross.tsv: 1 cross-object rules
sm-check: read scripts/adr-review/testdata/clean/clean.tsv: object clean, 9 transitions
sm-check: read scripts/adr-review/testdata/clean/owner.tsv: object owner, 2 transitions
sm-check: ok   clean table is well formed
sm-check: ok   clean table: no unreachable
sm-check: ok   clean table: no dead_ends
sm-check: ok   clean table: no traps
sm-check: ok   clean table: no nondeterminism
sm-check: ok   clean table: no empty_live
sm-check: ok   clean table: no cross-object problem
sm-check: self test: quote checker
sm-check: ok   verbatim quote under its heading accepted
sm-check: ok   altered quote refused
sm-check: ok   quote under the wrong heading refused
sm-check: ok   nested heading path accepted
sm-check: ok   quote from a later section with the same heading name refused
sm-check: ok   INFERRED without a reason refused
sm-check: ok   26-word quote refused
sm-check: self test: findings table
sm-check: ok   finding with a verbatim quote accepted
sm-check: ok   finding with an altered quote refused
sm-check: ok   type A finding with one quote refused
sm-check: ok   finding without a quote refused
sm-check: ok   repeated finding id refused
sm-check: ok   unknown finding type refused
sm-check: self test: diagram
sm-check: read scripts/adr-review/testdata/clean/_cross.tsv: 1 cross-object rules
sm-check: read scripts/adr-review/testdata/clean/clean.tsv: object clean, 9 transitions
sm-check: read scripts/adr-review/testdata/clean/owner.tsv: object owner, 2 transitions
sm-check: ok   diagram has a start and an end
sm-check: self test passed
```

### Reading the structural results

| checker result | meaning in the ADR text | finding | decision |
|---|---|---|---|
| trap `user-account: suspended, deprovisioned` | no sentence in `docs/` gives a way back from either state | B-08 | R-11 |
| trap `webauthn-credential: disabled` | a disabled passkey has no stated way out | B-05 | R-09 |
| trap `federated-identity: unlinked` | the state itself is INFERRED; nothing is said after an IdP-side removal | B-14 | R-12 |
| nondeterminism `session: [*] + passkey-passwordless-ok` | the text supports both a stamped and an unstamped session | A-05 | R-05 |
| nondeterminism `session: [*] + sso-assertion-ok` | no sentence says whether an SSO session is stamped | C-06 | R-05 |
| cross-object: `user-account.suspend` to pat, session, impersonation session, MFA challenge, setup token | no ADR sentence for any dependent object when its owner is suspended | B-03, B-13, C-01, B-01 | R-01, R-07, R-11 |
| cross-object: `user-account.password-expire` to session, impersonation session, pat | no ADR sentence for a forced reset of the owner | B-01, B-03 | R-01, R-07 |
| cross-object: `mfa-disable`, `passkey-delete`, `passkey-clone-signal` to session | a stamped session and the later loss of the factor | B-07 | R-05 |
| cross-object: `pat-revoke` to `parent-pat-revoked` | a PAT created with a PAT has no stated relation to it | B-10 | R-07 |
| cross-object: `idp-user-removed` to session | IdP-side removal and local sessions | B-14 | R-12 |
| empty cells `pat: expired x *`, `active x owner-*` | PAT expiry and owner changes | B-02, B-03 | R-07 |
| empty cells `machine-token: disabled x *`, `active x machine-reactivate` | tokens after the identity is made active again | B-04 | R-08 |
| empty cells `mfa-enrolment: pending x mfa-enroll`, `enabled x mfa-enroll`, `* x recovery-exhausted` | re-enrolment, pending lifetime, last recovery code | B-06 | R-10 |
| empty cells `mfa-challenge: pending x login-ok` | a second password step while a challenge is pending | C-02 | R-10 |
| empty cells `setup-token: active x materialize-fail, subject-suspended` | spent token with nothing created; blocked subject | A-04, C-09, B-13 | R-04, R-11 |
| empty cells `sso-login-state: pending x idp-initiated-assertion` | replay memory for the IdP-initiated case | B-11 | R-12 |
| empty cells `secret-version: * x secret-rollback, version-expire, audit-outage` | version states are not defined in the ten ADRs | B-15, A-02, A-03 | R-03, R-13 |

Empty cells judged not to matter and left without a recommendation: every cell of a terminal
state (the object is gone), `project-mfa-policy: off x use-on-mfa-project` (no policy, no
rule), `membership` and `invitation` cells that depend on ADRs with no file in `docs/`, and
`machine-identity: active x machine-reactivate`, `suspended x machine-suspend` (no-ops).
No unreachable state was found in any table.

## 7. Recommendations

Each recommendation names a decision that the ADR text does not contain. No ADR wording is
proposed. Who decides: Andrei, in every row.

| id | decision that is missing | options | rests on |
|---|---|---|---|
| R-01 | What a session and an impersonation session are: states, lifetime, what ends them, and what a change of the admin's or the target's account state does to a running impersonation | (a) a new ADR for both objects; (b) declare `server/http/auth_fsm_intended_test.go` the normative model and cite it from ADR-112; (c) leave undefined and accept that tests are written from code | B-01, C-07 |
| R-02 | The bound for machine-token revocation and for token lifetime | (a) refused on the next request, no cache window; (b) a stated maximum window equal to the cache TTL; and separately (c) non-expiring machine tokens allowed, (d) allowed only as an operator override, (e) not allowed | A-01, A-10 |
| R-03 | Which sentence governs a secret read and a secret delete while the audit log refuses rows | (a) ADR-112 governs both and the ADR-029 sentences are historical; (b) reads fail closed, deletes roll back (ADR-029 Serialization); (c) reads fail closed, deletes commit with the row owed (ADR-112 rule 2) | A-02, A-03 |
| R-04 | Whether consuming a setup token and applying its effect are one atomic step, and who recovers a spent token with no effect | (a) one transaction, the state cannot occur; (b) two operations, with a stated recovery (admin mints again; invitation stays pending); (c) two operations, recovery left to the operator | A-04, C-09 |
| R-05 | Which events put the second-factor stamp on a session and which remove it | per event: passwordless passkey login, SSO assertion, enrolment inside a confined session, refresh: stamp yes or no; and on `mfa-disable` or removal of the last passkey: (a) the stamp stays until the session ends, (b) the user's sessions lose it, (c) the user's sessions end | A-05, A-06, B-07, B-16, C-06, C-10 |
| R-06 | Where the rules tied to "the password step came first" apply for a passwordless login (lockout count, account-state gate) | (a) restate them for the passwordless path; (b) scope the older property to the two-step login | A-07 |
| R-07 | The PAT lifecycle beyond create, use, revoke | per event: expiry (refused, audited?), owner suspended, owner deprovisioned, owner forced to reset, owner changes password, PAT created with a PAT (related or independent), allowlist edit after creation, order of the revoked and address checks: state the effect or state "no effect" | B-02, B-03, B-10, B-12, C-04, C-05 |
| R-08 | The machine identity lifecycle in `docs/`, and whether tokens work again after the identity is made active | (a) tokens resume; (b) tokens stay refused and must be issued again | B-04, B-09 |
| R-09 | The way out of a disabled passkey and its effect on the account's passkey flag | (a) an admin or the owner can re-enable; (b) delete only; and (c) disabling the only passkey clears the flag, or (d) it does not | B-05 |
| R-10 | MFA enrolment and challenge edges | lifetime of a pending enrolment; enrol again while pending or enabled (replace, refuse); a second password step (cancels the first challenge or not); wrong codes counted towards a lock (yes with a number, or no) | B-06, C-02, C-03 |
| R-11 | Account states in `docs/`: the list, the ways back, and the re-check between two login steps | (a) publish the account-state ADR or a summary of it; (b) fold the states into the session ADR of R-01; and state whether the second login step and a setup token re-check the state | B-08, B-13, C-01 |
| R-12 | SAML login state and IdP-side changes | lifetime of a pending login; where one-time use is remembered for the IdP-initiated case; effect of an IdP-side removal or group change on local sessions and PATs (none until next login, or ended) | B-11, B-14 |
| R-13 | Whether secret versions need defined states in an ADR | (a) yes, one ADR section (current, superseded, deleted, readable or not); (b) no, the operations list is enough | B-15 |
| R-14 | Whether the stale and self-contradicting sentences are corrected now or at the next amendment of each ADR | (a) one clean-up change for the eight sentences; (b) each with its ADR's next amendment; (c) leave | A-08, A-09, D-01 to D-06 |
| R-15 | What a restricted PAT may do to an impersonation session, and whether a step-up grant ends with the session that opened it | (a) impersonation sessions are excluded from "the owner's sessions"; (b) included; and (c) the grant ends with the session, (d) it runs to its own expiry | C-07, C-08 |

## 8. Decisions needed from Andrei

One line per decision; options are in section 7.

1. R-01: define the session and the impersonation session (new ADR, or the intended-model test as the norm, or leave undefined).
2. R-02: machine tokens: refusal at once or within a stated cache window; non-expiring tokens allowed or not.
3. R-03: audit outage: which rule governs a secret read and a secret delete.
4. R-04: setup token: consume and effect atomic, or two steps with a stated recovery.
5. R-05: second-factor stamp: which logins set it, whether refresh keeps it, what factor removal does to it.
6. R-06: passwordless login: where the lockout and account-state rules of the password step apply.
7. R-07: PAT: effect of expiry, owner suspension, forced reset, password change, a PAT created with a PAT, allowlist edit, check order.
8. R-08: machine identity: lifecycle in `docs/`; tokens after reactivation resume or not.
9. R-09: disabled passkey: way out, and effect on the account flag.
10. R-10: MFA: pending-enrolment lifetime, re-enrolment, second challenge, wrong-code count.
11. R-11: account states: public list and ways back; re-check between the two login steps and at setup-token use.
12. R-12: SAML: login-state lifetime, IdP-initiated replay memory, IdP-side removal.
13. R-13: secret versions: states defined in an ADR or not.
14. R-14: the eight stale or self-contradicting sentences: correct now, with the next amendment, or leave.
15. R-15: restricted PAT against an impersonation session; step-up grant lifetime.

## 9. Retrospective test

Question: would the findings of this method, applied to the ADR text as it was at the parent
of each change, have pointed at what the change addressed? The ADR files were read with
`git show <parent>:docs/...`. Only the commit subjects and the ADR text were used.

| # | change | verdict | why |
|---|---|---|---|
| 1 | `a7cbdf45e` (PR 5766), impersonation re-check and restricted accounts | partly: B-01 and the cross-object line `user-account.password-expire -> impersonation-session.admin-forced-reset` | the method reports that no sentence covers a running impersonation when the admin is forced to reset; it says "undefined", it does not name the order of events or the cache that made the order matter |
| 2 | `74ed0f8f2` (PR 5780), cache entry cleared instead of marked | no | a cache entry is not a lifecycle object in any of the ADRs; the tables have no state for it |
| 3 | `117ff4211` (PR 5819), audit streams of restricted accounts | no | a long-lived stream is not an object or an event in the ten ADRs; no table row could carry it |
| 4 | `c8439304e` (F-SESS-1), configured session ceiling | no | no ADR states a session lifetime, so there was no sentence to compare; B-01 and the existing question AQ-112-01 are adjacent and do not name the ceiling |
| 5 | `2e4c4da71`, audit row before disclosure | no | ADR-112 did not exist at the parent and ADR-029 described the order as a design choice; the contradiction A-02 exists only since ADR-112 |

Result: **0 yes, 1 partly, 4 no, of five.** In all four "no" cases the cause was the same: the
thing that changed (a cache entry, a stream, a configured number, the order of two writes) is
not an object, state or event in the ADR text, so a model built from the text has no place
for it.

## 10. What this method cannot see

- Anything the ADRs do not name. Caches, streams, background jobs, configuration values and
  transaction boundaries are not objects in the text, so they are absent from the tables.
- Order inside one request and between concurrent requests. A row is one atomic step; races,
  retries and partial commits are not modelled.
- Rules that live only in code, in `INVARIANTS.md` files or in tests. The model is the ADR
  text, and an ADR that is silent yields an empty cell whether or not the code has a rule.
- Numbers. Lifetimes, windows and counts are guards without values unless the ADR states
  one (5 minutes for a challenge, 24 hours for a setup token).
- The meaning of a quote. The checker proves that a sentence is in the ADR under that
  heading. It does not prove that the row reads it correctly.
- Completeness of the event columns. The `#events-extra:` lists were chosen by the reviewer.
  An event nobody thought of gives no empty cell.
- ADRs outside the ten and their cited rules. B-14 and B-15 may be answered by an ADR that
  was not read; both are marked low confidence for that reason.
- Whether a gap is a defect. Types B and C are questions about the text. Three of them were
  compared with code and the code already answers them (the second login step, PAT use and
  setup-token use re-check the account state).

## 11. Fields the later steps need that could not be filled

- **Expected answer.** For every B and C row the text gives none, by construction; the
  `sequence` column ends in a question. For A rows there are two expected answers, one per quote.
  HTTP status is stated by the text only for the address allowlist (`403`) and the project
  MFA refusal.
- **Clock bounds.** Not stated for: session lifetime, impersonation lifetime, pending SSO
  login, pending MFA enrolment, PAT default expiry, the machine-token cache window. The
  temporal harness has `clock-4m`, `clock-6m` and `clock-25h` only.
- **Events outside the learner's alphabet**, needed by 32 of the 42 rows:
  `machine-token-issue`, `use-machine-token`, `machine-suspend`, `machine-revoke`,
  `machine-reactivate`, `passkey-register`, `passkey-login-ok`, `passkey-passwordless-ok`,
  `passkey-clone-signal`, `passkey-delete`, `mfa-enroll`, `mfa-activate`, `mfa-disable`,
  `use-on-mfa-project`, `sso-login-begin`, `sso-assertion-ok`, `idp-initiated-assertion`,
  `idp-user-removed`, `setup-token-mint`, `setup-token-consume`, `materialize-fail`,
  `audit-outage`, `secret-read`, `secret-delete`, `unsuspend`, `deprovision`, `pat-expire`,
  `pat-edit-allowlist`, `session-revoke`, a source-address change, a restricted-PAT mint,
  a step-up grant.
- **Guards with no observable.** `owner-lost-ceiling`, `owner-lost-permission`,
  `session-stamp=present` and `caller=restricted-pat` need a setup step in the harness
  (a role change, a stamped login, a scoped token) that the alphabet does not have.
- **`existing_test`.** The findings table has no such column. Mapping each row to a test
  is the code-check step; this review read code for the six D rows and three C/B rows only.
- **States defined in ADR-021 to ADR-025.** Not in `docs/`, so the user-account,
  machine-identity, invitation and membership tables are incomplete by design.

## 12. Files

- `docs/adr-review/2026-12-adr-review-1.md`: this document.
- `docs/adr-review/2026-12-adr-review-1.tsv`: the findings, columns
  `id type adr_1 section_1 quote_1 adr_2 section_2 quote_2 why sequence missing_events confidence known_as`.
- `docs/adr-review/sm/*.tsv`: 17 object tables and `_cross.tsv`.
- `scripts/adr-review/sm-check.py`: the checker (Python standard library only).
- `scripts/adr-review/testdata/`: planted and clean tables for the self test.
