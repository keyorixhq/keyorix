# JIT / SSO account offboarding: closing SCIM-7

Status: **PARTLY IMPLEMENTED** (checked against `origin/main` on 2026-12-29; the
sections below are the original design text, written when nothing was built).
F2 is built (`sso.providers[].scim_offboarding`: `internal/core/scim.go`
`scimMayOffboard`, `server/wire_sso.go` `wireSCIMOffboarding`) and F3 is built
for non-administrators (`internal/core/sso_local_login.go`
`ssoLocalLoginRefused`, NA-3 answered "b"). F1 (`sso.session_absolute_ttl`,
`sso.pat_max_idp_age`, `last_idp_login_at`) and F4 (OIDC back-channel logout)
are NOT implemented: no Go, YAML, SQL or web file mentions them. Design session
JIT-OFFBOARDING-DESIGN-1, 2026-12-08, against `origin/main` at `c59ff9918`.
Closes nothing by itself. It answers BACKLOG `JIT-OFFBOARDING-GAP` and the
**GAP accepted** residual of SCIM-7 in
[scim-and-sso-accounts.md](../security/threat-models/scim-and-sso-accounts.md).

The question a customer's security team will ask on day one is: **"When we
disable a user in our IdP, how long until that person cannot reach
Keyorix?"** On `main` the answer for an SSO/JIT account is "never, until a
Keyorix administrator acts". This note gives the exact timeline today, five
options with their costs, a recommendation, and the follow-up sessions that
would implement it.

## 1. Who is affected

An account is **IdP-managed** when `users.external_id` is non-empty. There are
two kinds, and they behave differently:

| Kind | How it is created | `external_id` | SCIM can act on it |
|---|---|---|---|
| SCIM-managed | `ProvisionSCIMUser` | the IdP's SCIM `externalId` | yes (`scimOwned`, `internal/core/scim.go:258-260`) |
| SSO/JIT | JIT create by `provisionSSOUser` (`internal/core/sso.go:846`), or a native account **claimed** by an SSO sign-in (`internal/core/sso.go:661`) | `sso:<provider>:<sub>` (`internal/core/sso.go:584`) | **no**. Every SCIM entry point refuses it with `ErrNotSCIMManaged` (`internal/core/scim.go:312`, `:734`, `:890`, `:919`), by decision #3493 (option A, 2026-10-20) |

So the gap covers three groups of customers. It is wider than "customers
without SCIM":

1. **SSO without SCIM** (most pilots): every account is `sso:`.
2. **SSO with SCIM**, where a user signed in through SSO before the IdP's SCIM
   push reached them, or the user was an existing native account. That account
   is `sso:` and SCIM ignores it. `internal/config/scim_jit_warning.go:14`
   warns about this combination at startup.
3. **SSO-claimed native accounts.** These are the worst case (§2, row L): the
   claim writes only `external_id` (`ClaimUserExternalIDIfUnset`,
   `internal/core/sso.go:661`), so the account **keeps its local password**.
   The password gate checks only `is_active` and the account state, not
   `external_id` (`internal/core/auth.go:110-119`). The reset path already
   treats a local password on an external account as an IdP bypass
   (`internal/core/auth.go:1349`), but the login path does not.
   Verified 2026-12-08 with a throwaway test (not committed) at `c59ff9918`:
   a native user claimed through `resolveSSOUser` then passed
   `VerifyPasswordCredentials` with the old password.

## 2. Offboarding timeline on `main` today

"Ends" means the next request with that credential is refused on every
replica. The auth cache (`validTokenTTL`, `server/middleware/auth.go:207`)
re-checks revocation live on every hit (AUTH-11 in
[authentication.md](../security/threat-models/authentication.md)), so once a
revocation is in the database it takes effect immediately.

### 2a. IdP events

| # | Event at the IdP | What Keyorix does, SCIM-managed account | What Keyorix does, `sso:` account |
|---|---|---|---|
| E1 | User **disabled**, SCIM `PATCH/PUT active=false` | One transaction: state `deprovisioned`, sessions and step-up grants purged (`internal/core/scim.go:419`), every PAT revoked (`internal/core/scim.go:575`); cache evicted after commit. Proven by `TestUpdateSCIMUser_DeactivateRevokesPATs` | Refused, nothing changes (`internal/core/scim.go:312`). Pinned by `TestJITOffboardingGap_PATSurvivesSCIMDeactivation` (`internal/core/scim_jit_pat_survives_idp_disable_test.go`) |
| E2 | User **deleted**, SCIM `DELETE` | Same, plus soft delete (`DeprovisionSCIMUser`, `internal/core/scim.go:725`, PAT revoke at `:864`). Proven by `TestDeprovisionSCIMUser_RevokesSessionAndPAT` | Refused (`internal/core/scim.go:734`), same pin test |
| E3 | User **disabled with no SCIM** (SSO-only install) | n/a | Nothing reaches Keyorix. The next SSO login fails at the IdP, but no existing credential is touched |
| E4 | User **removed from a group** | SCIM group PATCH changes membership only (`PatchSCIMGroup`, `internal/core/scim_groups.go:335`); no credential is revoked. Roles are resolved live on every request (`internal/core/pat.go:235`, `internal/core/auth.go:951`), so lost permissions apply on the next request | Applied **only at the user's next SSO login** by group/role reconcile (`internal/core/sso.go:323`, `:329`; SAML `:526`, `:532`). Existing sessions and PATs keep the old groups until then, which can be never |
| E5 | **IdP session ended** (user logs out at the IdP, or an admin kills the IdP session) | Nothing | Nothing. Keyorix keeps no IdP token or `sid`: only the `id_token` is read from the code exchange (`internal/core/sso.go:275`), default scopes are `openid profile email` with no `offline_access` (`server/wire_sso.go:262-265`), and the only SSO routes are providers, login and callback (`server/http/router.go:221-223`). No back-channel, front-channel, SLO or CAEP code exists |

### 2b. Time until access really ends, per credential (after E1, E2 or E3)

| Credential | SCIM-managed account (E1/E2) | `sso:` account (E1/E2/E3), defaults | Why |
|---|---|---|---|
| **Web session** (access window) | Immediately (purged in the transaction) | Until it is refreshed or expires. Default access window 24h (`internal/config/config_session.go:25`), but see the refresh row | Validation checks expiry, ceiling and local account state only (`internal/core/auth.go:904`, `:913`, `:923`) |
| **Refresh** of that session | Immediately (row gone) | **Unbounded by default.** `session.absolute_ttl` unset means no ceiling (`internal/config/config_session.go:42-50`), and refresh re-checks only the local account state (`internal/core/auth.go:661`). If `absolute_ttl` is set, at most that long after the last login (`internal/core/auth.go:453-460`) | The IdP is never consulted after login |
| **PAT** | Immediately (revoked in the transaction) | Until its `expires_at`. **Never** for a PAT created without one, which is allowed (`internal/core/pat.go:75-77`) | The owner gate checks local state only (`internal/core/pat.go:221`, `:229`) |
| **Local password login** (claimed native accounts, row L) | n/a (SCIM accounts get a random password, `internal/core/scim.go:78`) | **Unbounded.** The leaver can sign in with a password and mint new sessions and PATs | `internal/core/auth.go:110-119` has no `external_id` gate; JIT accounts are safe because they get a random password (`internal/core/sso.go:791`) |
| **Machine identity tokens** the leaver created or saw | Not revoked. Machine identities belong to a project; `CreatedBy` is attribution only (`internal/storage/models/models.go:2134`), and user offboarding sweeps only sessions and PATs (`internal/core/session_purge_tx.go:74-90`). Lifetime up to `MaxMachineTokenLifetimeDays` or never (`internal/core/machine_token_lifetime.go:12`, `:20-22`) | Same | By design (ADR-030): a leaver who copied a machine token keeps it until it is rotated. This is a leaver-process step, not an IdP signal, so it is **out of scope** here and listed for completeness |
| **Share "links"** | No public or anonymous share links exist. A share names a recipient user (`server/http/router.go:830`), who must authenticate. Access through shares ends exactly when the rows above end | Same | — |
| **Dynamic-secret leases** already issued to the leaver | Not revoked by any user offboarding path. They live until the lease TTL, capped install-wide at `dynamic_secrets.max_lease_ttl` (default 90 days, `internal/core/dynamic_secrets.go:32`) | Same | The credential is already outside Keyorix. Out of scope; listed for completeness |

The manual way out today, for all three groups, is an administrator running
`SuspendUser` (`internal/core/account_state.go:210`, sessions and PATs revoked
in the transaction at `:547` and `:559`) or `DeleteUser`
(`internal/core/users.go:1200`, `:1274`, `:1277`). The inactivity sweep
(`internal/core/inactivity_suspend.go`) is not scheduled (no entry in
`schedulerStarts`, `server/main.go:448`) and skips global administrators, so
it is not a control. Operator steps:
[CONFIGURATION.md, "Offboarding an SSO / JIT account"](../CONFIGURATION.md#offboarding-an-sso--jit-account).

## 3. Rules every option keeps

- **Offboarding is a revocation, so it commits even when audit is down.**
  Grants are refused when their audit row cannot be written in the same
  transaction (`INV-CORE-security-mutation-audit-same-tx`,
  `withAuditedMutation`, `internal/core/mutation_audit_tx.go:76`). Revocations
  commit and append an **owed** row afterwards
  (`internal/core/INVARIANTS.d/INV-CORE-revocation-audit-owed.md`, the
  `settle` pattern of `setAccountStateUnsettled`,
  `internal/core/account_state.go:263`). Every new path below must use the
  existing revocation entry points (`SuspendUser`-style state change, or
  `DeleteSessionsForUserExcept` / `RevokeAllPersonalAccessTokensForUser`),
  never a new write path, so it inherits that rule and joins
  `TestLoginBlockingTransitions_RevokeEveryCredential`.
- **Fail closed on our side, never on the attacker's word.** An unverifiable
  signal changes nothing. "The IdP could not be reached" is never read as "the
  user is disabled" (that would let an IdP outage suspend the whole install),
  and never as "the user is fine" beyond a bounded time.
- **The last-admin guard applies** to any IdP-driven deactivation
  (`guardLastAdminDeactivation`, SCIM-5). SSO-4's single-IdP-admin posture is
  unchanged.
- **No audit row per refused request on an unauthenticated endpoint.**
  Refusals there are counted and rate-limited, not written row by row (audit
  flooding).

## 4. Options

### (a) SCIM deactivate already revokes sessions and PATs: verified, plus an opt-in extension (a1)

**Verified true for SCIM-managed accounts** (E1/E2 above; SCIM-3, SCIM-4;
tests `TestUpdateSCIMUser_DeactivateRevokesPATs`,
`TestDeprovisionSCIMUser_RevokesSessionAndPAT`, run green at `c59ff9918` in
this session). So for those accounts the gap is closed. It remains for the
three groups in §1, and group 2 includes SCIM customers.

**a1: per-provider SCIM offboarding of `sso:` accounts.** This is "option B"
of #3493, narrowed. A new provider key `sso.providers[].scim_offboarding`
(bool, default `false`). When it is on, SCIM `active=false` and `DELETE` may act
on that provider's `sso:` accounts (located by the existing `FindSCIMUser`
email or `externalId` lookup). **Only the deactivate and delete transitions are
allowed.** Attribute edits (email, userName, `externalId`) and reactivation
stay refused, so a leaked SCIM token can at most disable those accounts (it can
already disable every SCIM-managed one, SCIM-5). It cannot rebind or take one
over, which was the reason for #3493. Reactivation stays an administrator
action, or happens by the user's next successful SSO login if NA-2 chooses
that.

- New endpoint: none. New config: the provider key above.
- IdP unreachable: SCIM is a push, so nothing happens; the bound falls back to (d).
- Audit: the existing SCIM deactivate/deprovision events, with the provider
  named in the description. A revocation, so the owed-row rule applies.
- Tests: rewrite `TestJITOffboardingGap_PATSurvivesSCIMDeactivation` to the
  new contract with the key on, and keep a key-off case that still pins the
  refusal (its doc comment requires a rewrite, not a deletion). Add cases: key
  on with PATCH of email or `externalId` still refused; last `sso:` admin
  refused; a row in `TestLoginBlockingTransitions_RevokeEveryCredential`.
- Effort S-M. Risk: low. It reopens part of a maintainer decision, so it is
  **NEEDS ADMIN (NA-1)**.

### (b) OIDC Back-Channel Logout endpoint

Implements OpenID Connect Back-Channel Logout 1.0: the IdP POSTs a signed
`logout_token` when the user's IdP session ends or the user is disabled.

- New endpoint: `POST /api/v1/auth/sso/{provider}/backchannel-logout`,
  unauthenticated (the token is the credential), form body `logout_token`.
  New config: `sso.providers[].backchannel_logout` (bool, default `false`).
  Operators register the URL at the IdP.
- Verification: the same JWKS and algorithm allowlist as the `id_token`
  (AUTH-4), `iss` equal to the provider's issuer, `aud` containing the client
  id, `iat` within skew, the back-channel `events` member present, `nonce`
  absent, `sub` present (we store no `sid`). `jti` single-use across replicas
  (a small table with a unique index, `INSERT ... ON CONFLICT DO NOTHING`, then
  read back; rows pruned after the token's lifetime).
- Effect: resolve `sso:<provider>:<sub>` and delete **all sessions** of that
  user (`DeleteSessionsForUserExcept`). **PATs are not revoked.** IdP logout
  also fires on an ordinary "log out", and revoking a user's CI tokens every
  time they sign out of the IdP would be wrong. PAT lifetime is bounded by (d).
  An unknown `sub` gives 200 with no change (no account oracle).
- IdP unreachable (JWKS): 503, nothing revoked, never accept an unverified
  token. Whether the IdP retries depends on the vendor, so this is
  best-effort, and (d) is the guaranteed bound.
- Audit: `auth.sso_backchannel_logout` (revocation, owed row, so audit being
  down never fails the call). Rejected tokens are counted and rate-limited, not
  audited row by row (§3).
- SAML: no equivalent. ADR-063 ships no Single Logout, and SOAP SLO is rarely
  deployed. SAML customers rely on (a1) or (d).
- IdP coverage: not checked. This sandbox can reach only GitHub and the Go
  module servers, so vendor support for back-channel logout could not be read
  here. The implementing session must check it for the pilot customer's IdP
  before committing to (b).
- Tests: a signed test JWKS. A valid token removes sessions; wrong `aud`,
  wrong `iss`, missing `events`, `nonce` present, `alg=none`, expired `iat`,
  replayed `jti` (also across two `*gorm.DB` replicas on Postgres) and JWKS
  unreachable must each leave every row intact. Audit unavailable: sessions
  still removed and an owed row exists. A `sub` from another provider is not
  matched. Plus an API journey entry against a real server.
- Effort M-L. Risk: medium (a new unauthenticated endpoint on the auth
  boundary). **Needs an ADR** in its implementing session (precedent:
  ADR-063, ADR-031). This design adds no endpoint, so it reserves none.

### (c) Scheduled re-validation of the IdP account

A scheduler job (`startSSORevalidationScheduler`, one line in
`schedulerStarts`) asks the IdP, every `sso.providers[].revalidate_interval`,
whether each `sso:` user is still valid.

- The only IdP-neutral way to ask is to **refresh a stored IdP refresh
  token**: the IdP answers `invalid_grant` for a disabled user. `userinfo`
  needs a live access token, which is the same problem. This means requesting
  `offline_access`, then storing each user's IdP refresh token encrypted under
  the KEK. That is new key material in the encryption layer, so it **needs an
  ADR first** (`docs/VERSIONING.md:74`), and it must be covered
  by KEK rotation and backup.
- `invalid_grant` (a definitive "no"): the user goes to state `deprovisioned`
  through the revocation path (sessions and PATs revoked, owed audit row
  `auth.sso_revalidation_deprovisioned`), and a run row
  `admin_job.sso_revalidation_run` is written, as
  `admin_job.suspend_inactive_users_run` is today.
- IdP unreachable or 5xx: **never** deactivate. Count consecutive failures,
  emit a security warning and an admin notification after a grace period;
  the bound falls back to (d). Choosing between "keep access and alert" and
  "block all SSO users after N hours of IdP outage" is **NEEDS ADMIN (NA-4)**.
- SAML: no refresh token, so no coverage.
- Tests: an `httptest` token endpoint answering `invalid_grant`, 500 and a
  timeout; a two-replica run takes the job's named lock once.
- Effort L. Risk: medium-high (token storage, per-vendor refresh behaviour,
  load on the IdP). **Not recommended now.**

### (d) Bound every SSO credential by the age of the last IdP login

The brief's "hard cap on PAT lifetime for SSO users", made sharper. A cap
measured from PAT *creation* (d0) still leaves up to the full cap for a PAT
minted the day before the user left, and does nothing for a claimed account's
password. A bound measured from the **last successful IdP login** follows the
IdP: a disabled user can no longer log in, so everything they hold dies on
schedule.

- d1, sessions: `sso.session_absolute_ttl` (duration). `CompleteSSO` and
  `CompleteSAML` set `AbsoluteExpiresAt` from it when minting (the
  `newSessionRow` ceiling, `internal/core/auth.go:453-460`). Already enforced
  at validation and refresh, so there is no new code on the request path. No
  schema change.
- d2, PATs: `sso.pat_max_idp_age` (duration). A new column,
  `users.last_idp_login_at`, is stamped **only** by a successful
  `CompleteSSO`/`CompleteSAML` (not by password login, unlike `RecordLogin`).
  `ValidatePATToken` and `CurrentPATRestriction` (`internal/core/pat.go:213`
  and `:314`) refuse a PAT whose owner has a non-empty `external_id` and a
  `last_idp_login_at` older than the bound. They answer like an expired PAT
  (a notification once per PAT, as `emitPATExpiredNotification` does), with
  no audit row on the hot path. The user's next SSO login revives the PAT,
  which is correct: the IdP has just vouched for them again.
- d3, claimed native accounts (row L): refuse local password, TOTP and
  WebAuthn login for an account whose `external_id` starts with `sso:`, as
  `RequestPasswordReset` already does for every external account
  (`internal/core/auth.go:1349`). How this works for an SSO-claimed global
  administrator (break-glass when the IdP is down, SSO-4) is **NEEDS ADMIN
  (NA-3)**.
- IdP unreachable: no IdP call is made, so there is no new failure mode. An
  IdP outage longer than the bound stops IdP-managed PATs. That is fail-closed
  by construction and the reason the default bound should be days, not hours.
- Audit: no new event on the request path (precedent: expired PATs). The
  settings appear in `keyorix-server admin validate` and as a `SECURITY:`
  warning when SSO with `auto_provision` is on and d2 is unset (as
  `scim_jit_warning.go` does).
- Tests (clock-injected): a PAT works at bound minus one minute and is refused
  at bound plus one minute after the last IdP login; a native (non-IdP) PAT is
  unaffected; a password login does not stamp `last_idp_login_at`; an SSO login
  revives it; the cache-hit re-check refuses too (AUTH-11 path).
- Effort S-M. Risk: low technically. It changes behaviour for existing PATs
  of SSO users, so the default value is **NEEDS ADMIN (NA-2)**.

### (e) CAEP / Shared Signals Framework receiver, later

An SSF receiver (RFC 8417 Security Event Tokens, CAEP `session-revoked` and
`credential-change`, RISC `account-disabled`) is the general form of (a1) and
(b): one verified push channel for "end sessions" and "disable account". It
needs stream management, SET verification, delivery (push or poll) and
replay state. It also needs an ADR, and vendor transmitter support could not
be checked from here (same blocker as (b)). **Defer.** Revisit when a pilot
customer's IdP transmits SSF and asks for sub-minute revocation without SCIM.
Built on (b)'s token-verification and replay table, it is incremental.

## 5. Comparison and recommendation

| Option | Closes for | Bound after IdP disable | IdP dependency | New endpoint | ADR | Effort | Product decision |
|---|---|---|---|---|---|---|---|
| a (as is) | SCIM-managed accounts | Immediate | SCIM push | — | — | done | — |
| a1 | `sso:` accounts at SCIM customers | Immediate | SCIM push | — | no | S-M | **NA-1** |
| b | Session part, OIDC IdPs that send it | Immediate for sessions; PATs need (d) | IdP push, best-effort | yes | **yes** | M-L | — |
| c | OIDC with refresh tokens | revalidate interval | IdP pull | — | **yes** (key material) | L | **NA-4** |
| d1+d2 | Every SSO account, OIDC and SAML, SCIM or not | Sessions: `session_absolute_ttl` after last login. PATs: `pat_max_idp_age` after last IdP login | none | — | no | S-M | **NA-2** |
| d3 | Claimed native accounts' local password | Immediate (no local path) | none | — | no | S | **NA-3** |
| e | Everything, eventually | Immediate | IdP push | yes | **yes** | L | defer |

**Recommendation.**

1. **Phase 1 (before any SSO pilot): d1 + d2 + d3, and a1.** Together they
   give a promise that holds for every IdP and both protocols: *"With SCIM,
   disabling a user revokes every Keyorix session and token immediately.
   Without SCIM, no session outlives `sso.session_absolute_ttl` and no token
   outlives `sso.pat_max_idp_age` after the user's last IdP login; local
   passwords of IdP-bound accounts are refused."* No new endpoint, no ADR, no
   IdP call, no new failure mode.
2. **Phase 2: (b)**, but only for a pilot whose IdP sends back-channel logout
   and who needs session revocation faster than d1. Write the ADR first.
3. **(c) and (e) deferred.** (c) adds IdP refresh-token storage to the key
   hierarchy for a bound that (d) already gives without it. (e) when a
   customer's IdP transmits SSF.

After phase 1, SCIM-7 can move from "GAP accepted" to "bounded, configurable"
for non-SCIM installs and "closed" for SCIM installs with a1 on.

## 6. NEEDS ADMIN (product decisions, each with a recommendation)

| Id | Question | Options | Recommendation |
|---|---|---|---|
| NA-1 | Reopen #3493 narrowly: may SCIM deactivate or delete `sso:` accounts of a provider that opts in? | a: yes, per-provider `scim_offboarding`, deactivate/delete only, default off; b: no, keep option A | **a.** The #3493 risk was takeover through attribute rewrite, and a1 forbids every attribute edit. What is left is the same DoS power the token already has over SCIM accounts |
| NA-2 | Defaults for `sso.session_absolute_ttl` and `sso.pat_max_idp_age` | a: off when absent, `SECURITY:` warning, new-install config template sets 12h / 30d; b: on by default (12h / 30d) for every install, with an UPGRADING note; c: off, documented only | **a.** b would silently break CI PATs of SSO users who have not signed in for 30 days on upgrade. a makes the gap visible at every start and in `validate` and gives pilots the setting in the template. Move to b one minor release later |
| NA-3 | Local login for SSO-claimed native accounts | a: refuse for all `sso:` accounts, `recover-admin` stays the break-glass; b: refuse for non-admins, keep for global admins and name them in the startup warning; c: keep, document | **b.** It closes the leaver path for ordinary users at once. It keeps SSO-4's "a second admin not dependent on the IdP" posture working for admins who were native before SSO. Admins are few, and the startup warning lists them |
| NA-4 | Only if (c) is ever built: IdP unreachable for longer than the grace period | a: keep access, alert; b: block all SSO users' credentials | **a**, with (d) as the hard bound. b turns an IdP outage into a full Keyorix outage |

ADR: this note adds no endpoint and no key material, so no ADR draft is filed
and no number was reserved. Options (b), (c) and (e) each need an ADR in their
implementing session (`adr-reserve <TAG>`). ADR files go through Andrei's gate.

## 7. Follow-up session briefs

Each brief is self-contained and pasteable. All are `internal/core` auth
lane, Opus (auth/session lifecycle). One PR each, based on `main`. Each must
rewrite, not delete, `TestJITOffboardingGap_PATSurvivesSCIMDeactivation` if it
changes the pinned behaviour, and must update the SCIM-7 row and the
CONFIGURATION fragment in the same PR.

**F1 JIT-OFFB-FRESHNESS-1: d1 + d2 (IdP-login age bound).**
Files: internal/config/config_sso.go (two keys), the user model and a
migration (`last_idp_login_at`), internal/core/sso.go (stamp in both
completions; `session_absolute_ttl` at mint), internal/core/pat.go (both
validation paths), docs/configuration.d (one fragment per key),
docs/upgrading.d note, changelog.d fragment, internal/config/scim_jit_warning.go
(extend the warning). Red first: a PAT of an `sso:` owner whose last IdP login
is older than the bound is accepted on `main`; the new test fails there
(`redproof.sh`). Green: the clock-injected cases in §4(d). Coordination: the
PAT validation path is next to OPT-READPATH-2's credential lookups. Start
after it merges, or keep the change inside `ValidatePATToken` only. Depends
on NA-2.

**F2 JIT-OFFB-SCIM-ADOPT-1: a1 (opt-in SCIM offboarding of `sso:` accounts).**
Files: internal/core/scim.go (a deactivate/delete-only predicate next to
`scimOwned`; `UpdateSCIMUser` and `DeprovisionSCIMUser` use it only for the
active=false and delete transitions), internal/config/config_sso.go (provider
key), core wiring for the provider set, the pin test rewritten with key-on and
key-off cases, a row in `TestLoginBlockingTransitions_RevokeEveryCredential`,
the SCIM-2/SCIM-7 rows, docs/configuration.d fragment. Red first: with the key
on, SCIM active=false for an `sso:` user leaves its PAT valid on `main`. Must
also show that key-on PATCH of email or `externalId` is still refused and that
the last-admin guard holds. Depends on NA-1.

**F3 JIT-OFFB-LOCAL-LOGIN-1: d3 (no local login for SSO-claimed accounts).**
Files: internal/core/auth.go (`VerifyPasswordCredentials` / login gate; the
same refusal for TOTP and WebAuthn completions), an INVARIANTS.d fragment
("an `sso:` account has no local login path", per NA-3's admin rule), the
startup and `validate` warning listing claimed admins, docs/upgrading.d note.
Red first: a claimed native account passes `VerifyPasswordCredentials` with
its old password on `main` (the probe in §1, committed as a test). Coordination:
next to FIX-3277's login/MFA/WebAuthn handlers. The change is in core, but
schedule it after FIX-3277 merges. Depends on NA-3.

**F4 JIT-OFFB-BCL-1: (b) OIDC back-channel logout.** Only if a pilot's IdP
sends it. Step 1 is the ADR (`adr-reserve`, Andrei's gate) and a vendor check
for the pilot IdP. Files: a new core file for logout-token verification and
session revocation, a `jti` replay table and migration, the SSO handler and
router (`server/http/router.go` next to `:221-223`), openapi.yaml, the provider
config key, an API journey entry. Red first: the route answers 404 on `main`.
Green: the §4(b) matrix including the two-replica `jti` replay on Postgres.
Coordination: per-route rate limits belong to HARDEN-HTTP-1's area.

Not briefed: (c) and (e), deferred by §5.
