# SSO flow state coverage: which login steps are fuzzed as a sequence

Audit SSO-STATE-AUDIT-1, read-only. Question: for the OIDC and SAML interactive
login flows, which steps are covered by a fuzz target **as a sequence of steps**
under a hostile or misbehaving IdP, and which are covered only one message at a
time (or only by a unit test)?

Scope: interactive human login (`GET /auth/sso/{provider}/login`, `GET
/auth/sso/{provider}/callback`, `GET /auth/saml/{provider}/login`, `POST
/auth/saml/{provider}/acs`, routes in `server/http/router.go:221-228`). The machine
OIDC federation path (`internal/core/oidc.go`, ADR-031) is a different flow and is
not covered here. No fuzz target was run for this audit. The unit tests cited below
were run on `bba8fd34e855` and pass.

## Summary

Every fuzz target for these flows drives Begin or one callback per input. The
state row is usually seeded by the harness. No target calls Complete twice for one
Begin, and none holds two live Begin rows and pairs state A with IdP material
issued for B. The closest to a real sequence is `FuzzFederatedLoginHandlers`: real
begin handler, then ONE callback or ACS, over the real core on SQLite. Single use
of the state, `InResponseTo` binding, PKCE binding and the double-click race are
each covered by unit tests or by mock-call-count oracles, not by a fuzz target
that exercises the real consume path in sequence.

## Flow in one paragraph

**OIDC.** `BeginSSO` (`internal/core/sso.go:191`) stores an `SSOLoginState` row
(State, Nonce, Provider, ReturnTo, PKCE CodeVerifier, ExpiresAt = now + 10 min) and
redirects. `CompleteSSO` (`sso.go:249-371`) consumes the row (single use), checks
the provider and expiry (`validateSSOLoginState`, `sso.go:232`), exchanges the code
with the stored verifier, verifies the id_token (`verifyIDToken`, `sso.go:1501`:
nonce, iss, aud, azp, exp), resolves or provisions the user, applies the login
gates and mints the session (`mintAuditedLoginSession`, `internal/core/auth.go:398`).

**SAML.** `BeginSAML` (`sso.go:394`) stores a row where State is the RelayState and
Nonce is the AuthnRequest ID. `CompleteSAML` (`sso.go:426-564`) consumes the row,
checks provider and expiry, then calls `ParseResponse(r, []string{st.Nonce})`
(`internal/saml/provider.go:256`), which binds `InResponseTo` to that ID, then the
same linking, gates and session mint.

## Targets cited (key to the table)

| Short name | Target | File:line |
|---|---|---|
| FedHandlers | `FuzzFederatedLoginHandlers` | `server/http/handlers/federated_login_fuzz_test.go:711` |
| TokenEndpoint | `FuzzCompleteSSOTokenEndpoint` | `internal/core/sso_token_endpoint_fuzz_test.go:269` |
| OIDCLinking | `FuzzCompleteSSOProvisionAndLinking` | `internal/core/sso_oidc_provision_fuzz_test.go:505` |
| SAMLLinking | `FuzzCompleteSAMLAccountLinking` | `internal/core/saml_account_linking_fuzz_test.go:248` |
| SAMLRealParser | `FuzzSAMLRealParserAccountLinking` | `internal/core/saml_real_parser_linking_fuzz_test.go:448` |
| ClaimRace | `FuzzCompleteSAMLFirstFederationClaimRace` | `internal/core/sso_claim_race_fuzz_test.go:676` |
| Gates | `FuzzSSOLoginGatesMatchPasswordLogin` | `internal/core/sso_login_gates_fuzz_test.go:268` |
| IDTokenSingle | `FuzzSSOIDTokenSingleConstraintViolation` | `internal/core/jwt_single_constraint_fuzz_test.go:432` |
| IDTokenClaims | `FuzzVerifyIDTokenClaims` | `internal/core/sso_claims_fuzz_test.go:36` |
| Conditions | `FuzzSAMLConditionsBinding` | `internal/saml/conditions_binding_fuzz_test.go:38` |
| ReturnTo | `FuzzReturnToOpenRedirectDifferential` | `internal/core/rules/sso_returnto_redirect_fuzz_test.go:18` |
| OAuth2Token | `FuzzOAuth2HostileTokenEndpoint` | `fuzz/thirdparty/oauth2sso/oauth2sso_fuzz_test.go:164` |

What each one actually does, where it matters for a cell:

- `FedHandlers` mutates state/RelayState (wrong value, polluted params), code, the
  `error` param, provider name, method and content type. Its SAML stub ignores the
  request IDs (`federated_login_fuzz_test.go:100`), and its OIDC IdP is a local
  token endpoint that signs a real id_token. Oracles F1-F8 cover cookie and session
  minting, cookie attributes, open redirect, ReturnTo, canary leak, status classes
  and that the token endpoint is reached only with a real state and code.
- `TokenEndpoint` is one `CompleteSSO` call against a hostile token endpoint with a
  mock state row (oracle: callback provider, row provider, row expiry, state
  equality, HTTP status, id_token is the signed one).
- `SAMLLinking` uses a stubbed parser and asserts it saw exactly the stored request
  ID as the only acceptable `InResponseTo`, and that the relay is consumed once.
- `SAMLRealParser` uses the real parser and real SQLite, but always sets the
  response's `InResponseTo` to the stored nonce (`:345`), one call (`:315`).
- `ClaimRace` runs two replicas and two logins, each with its own relay
  (`relay-%d`); SAML only.
- Every other `internal/saml` fuzzer calls `ParseResponse(req, nil)`, so request-ID
  matching is not exercised by them (for example `FuzzSAMLConditionsBinding`).

## Coverage table

Cell legend: a target name with `file:line` (in the key above), `unit test only`
with the test name, `NOT COVERED`, or `N/A` with the code reason. OIDC and SAML are
split inside a cell with `OIDC:` and `SAML:` where they differ.

Columns, in order: **(1)** replay of the same response; **(2)** unsolicited
response; **(3)** another request's InResponseTo/state/nonce; **(4)** expired or
not-yet-valid; **(5)** duplicate callback (double click); **(6)** out-of-order
steps; **(7)** authorization code reuse; **(8)** redirect/RelayState tampering;
**(9)** session fixation across the flow; **(10)** PKCE verifier mismatch.

### Step 1: SP-initiated start, state/nonce/request-ID creation

| # | Cell |
|---|---|
| 1 | N/A: every Begin draws a fresh random state (`randToken`, `sso.go:1590`) and the row's `State` is a unique index (`models/models.go:220`); there is no response to replay at this step. |
| 2 | N/A: Begin is SP-originated by definition. |
| 3 | N/A at creation. Pairing is checked at the callback (step 2). |
| 4 | N/A at creation; the 10 min expiry is checked at the callback (`validateSSOLoginState`, `sso.go:232`). |
| 5 | N/A: each Begin creates its own row; repeated Begins are bounded per IP by `IsSSOBeginRateLimited` (`internal/core/rate_limit.go:341`). |
| 6 | N/A: Begin has no prerequisite step. |
| 7 | N/A: no code exists yet. |
| 8 | `ReturnTo` (`internal/core/rules/sso_returnto_redirect_fuzz_test.go:18`); `FedHandlers` (`federated_login_fuzz_test.go:711`, return_to and open-redirect oracles). |
| 9 | N/A: Begin sets no cookie and reads no session (`handlers/sso.go:93-115`, `handlers/saml.go:42-64`), so no pre-login session can be fixed. |
| 10 | OIDC: unit test only `TestBeginSSO_IncludesPKCES256Challenge` (`internal/core/sso_pkce_test.go:27`). SAML: N/A, no code flow. |

### Step 2: IdP response or callback received, state looked up and consumed

| # | Cell |
|---|---|
| 1 | Now covered as a sequence at the core level (real SQLite, one Begin, two callbacks): OIDC `TestSSOStateSequence_OIDC/replay_same_callback_one_session_one_exchange` (second callback refused, one session, one token-endpoint hit; red leg `replay_red_leg_restored_row_mints_second_session`), SAML `TestSSOStateSequence_SAMLRealParser/replay_same_acs_post_one_session`. Not covered through the HTTP handlers. Also unit test: `TestSSOLoginState_CreateConsumeIsSingleUse` (`internal/storage/store/local_sso_test.go:21`). `OIDCLinking` (`:505`) and `SAMLLinking` (`:248`) assert "consumed exactly once" against a mock, in a single call. |
| 2 | OIDC and SAML: `FedHandlers` (`:711`), unknown or wrong state refused. SAML also unit test only `TestCompleteSAML_BadRelayState_S13` and `TestCompleteSAML_EmptyRelayState_S13` (`server/http/handlers/handlers_s13_test.go:190`, `:213`). SAML IdP-initiated is additionally refused at startup (`docs/operator/startup-refusals.md:249`: no assertion-replay cache), and `CompleteSAML` always needs a stored RelayState. |
| 3 | Now covered at the core level with two live Begins: OIDC `TestSSOStateSequence_OIDC/cross_request_nonce_no_session` (other row's nonce under this state; the other login stays completable), SAML `TestSSOStateSequence_SAMLRealParser/cross_request_in_response_to_no_session` (real parser; red leg `cross_request_red_leg_swapped_nonce_is_accepted`). `FedHandlers` still mutates state only to a wrong value. |
| 4 | OIDC: `TokenEndpoint` (`:269`, row expiry in the oracle). SAML: `TestSSOStateSequence_SAMLRealParser/expired_row_no_session` (real parser, real store, with a live-row control); OIDC also `TestSSOStateSequence_OIDC/expired_row_no_session_no_exchange` (token endpoint never reached). |
| 5 | Now covered at the core level: OIDC `TestSSOStateSequence_OIDC/double_click_one_session`, SAML `TestSSOStateSequence_SAMLRealParser/double_click_one_session` (8 concurrent callbacks, exactly one wins, one session). sqlite with one connection serialises them; replicas on Postgres are not exercised here. Also unit tests: `TestConcurrency_ConsumeSSOLoginState_OnlyOneWins` (`local_sso_test.go:55`), `TestConsumeSSOLoginState_LostRaceIsTheSameNotFound` (`:102`). `ClaimRace` (`:676`) uses distinct relays, not one relay twice. |
| 6 | Callback before Begin and a state under another provider name: `FedHandlers` (`:711`, provider and state mutation). A SAML-typed provider on the OIDC callback: unit test only `TestCompleteSSO_RejectsSAMLTypedProvider` (`internal/core/sso_test.go:783`). ACS posted to an OIDC provider and the reverse: `TestSSOStateSequence_OIDC/cross_protocol_no_session` (core level: no session, no token-endpoint call). Missing, empty, unknown and altered state or code: `TestSSOStateSequence_OIDC/missing_or_wrong_parameters_no_session`, SAML `TestSSOStateSequence_SAMLRealParser/missing_relay_or_response_no_session`. |
| 7 | N/A: see step 4. |
| 8 | `FedHandlers` (`:711`, state/RelayState and polluted query/form params). The state is only a lookup key; `ReturnTo` is stored server-side at Begin and the completion URL is operator-configured (`SSOCompleteURL`), so a tampered state cannot choose a redirect. |
| 9 | `FedHandlers` (`:711`, F1/F2: no session cookie without a valid login; cookie attributes). The `error` and missing-code paths mint nothing (`handlers/sso.go:128-138`). |
| 10 | N/A at receipt; see step 4. |

### Step 3: assertion or ID-token validation

| # | Cell |
|---|---|
| 1 | SAML: there is no assertion-replay cache (`docs/operator/startup-refusals.md:249`), so replay protection is exactly state single-use plus `InResponseTo`. Unit test only: `TestParseResponse_Property_InResponseToBinding` (`internal/saml/provider_validation_properties_test.go:218`). OIDC: now covered as a sequence by `TestSSOStateSequence_OIDC/replay_same_callback_one_session_one_exchange` (state single-use then nonce path). SAML replay: `TestSSOStateSequence_SAMLRealParser/replay_same_acs_post_one_session` (byte-identical ACS post, one session). |
| 2 | SAML: `Conditions` (`internal/saml/conditions_binding_fuzz_test.go:38`, IdP-initiated refused unless allowed), unit test only `TestNewProvider_Property_IDPInitiatedOffByDefault` (`provider_validation_properties_test.go:252`) and the "no request pending" case of `TestParseResponse_Property_InResponseToBinding`. `Provider.AllowIDPInitiated` (`internal/saml/provider.go:53`) is not reachable from config. OIDC: N/A, the id_token is only reached through a consumed state. |
| 3 | OIDC nonce: `IDTokenSingle` (`jwt_single_constraint_fuzz_test.go:432`), `IDTokenClaims` (`sso_claims_fuzz_test.go:36`), both with a fixed expected nonce, never a second row's. OIDC cross-row nonce: `TestSSOStateSequence_OIDC/cross_request_nonce_no_session`. SAML `InResponseTo`: covered by the table case `TestSSOStateSequence_SAMLRealParser/cross_request_in_response_to_no_session` (not a fuzz target). `SAMLRealParser` (`:448`) always matches it and the other saml fuzzers pass nil request IDs. Unit test only: `TestParseResponse_Property_InResponseToBinding` (`provider_validation_properties_test.go:218`). |
| 4 | OIDC exp/iat/nbf: `IDTokenSingle` (`:432`), `IDTokenClaims` (`:36`). SAML NotBefore/NotOnOrAfter: `Conditions` (`:38`). |
| 5 | N/A: validation is stateless; duplication is decided at consume (step 2). |
| 6 | N/A: validation has no ordering dependency beyond a consumed row. |
| 7 | N/A. |
| 8 | N/A: the parser and the id_token verifier do not read RelayState or `state`. |
| 9 | N/A: nothing is minted here. |
| 10 | N/A. |

### Step 4: code and token exchange (OIDC only; SAML has no back channel)

| # | Cell |
|---|---|
| 1 | N/A on the SP side beyond state single-use: the state is consumed before the exchange (`sso.go:249-371`), so the SP presents a code at most once per Begin. See step 2 for the NOT COVERED replay. |
| 2 | N/A: an exchange only follows a consumed state. |
| 3 | Now covered: `TestSSOStateSequence_OIDC/cross_request_nonce_no_session` (two live rows, loopback token endpoint issuing the other row's nonce). `TokenEndpoint` (`:269`) still seeds one row. |
| 4 | `TokenEndpoint` (`:269`, row expiry and hostile responses); id_token timing: step 3. |
| 5 | Now covered: `TestSSOStateSequence_OIDC/double_click_one_session` (token endpoint hit once). |
| 6 | `TokenEndpoint` (`:269`) and `OAuth2Token` (`oauth2sso_fuzz_test.go:164`, hostile token-response parsing only). |
| 7 | N/A: code single-use is enforced by the IdP; the SP sends each code once because the state is single-use. No target models an IdP that honours a reused code, and no SP invariant beyond state single-use exists to assert. |
| 8 | N/A: `redirect_uri` is operator-configured, not request-derived. |
| 9 | N/A. |
| 10 | Unit test only: `TestCompleteSSO_ReplaysPKCEVerifierOnExchange` (`sso_pkce_test.go:57`), `TestCompleteSSO_OmitsVerifierForPrePKCEState` (`:97`). Now covered as a table case, not as fuzz: `TestSSOStateSequence_OIDC/pkce_verifier_of_another_row_no_session` and `pkce_stored_verifier_swapped_in_db_is_refused_by_idp` (the loopback token endpoint enforces S256(verifier) == the challenge from authorize time). |

### Step 5: account linking or first federation

| # | Cell |
|---|---|
| 1 | Now covered (OIDC): `TestSSOStateSequence_OIDC/repeat_login_creates_no_user` (three Begin/Complete rounds for one known subject: three sessions, no new user row). SAML repeat login is not a separate case. |
| 2 | N/A: only reached after a validated response. |
| 3 | N/A. |
| 4 | N/A. |
| 5 | SAML: `ClaimRace` (`:676`, two logins racing the first-federation claim, distinct relays). OIDC: now covered by `TestSSOStateSequence_OIDC/first_federation_race_one_user` (4 racing logins for one new subject, auto-provision on: exactly one user row; sqlite serialises, so the replica race stays unexercised). |
| 6 | N/A. |
| 7 | N/A. |
| 8 | N/A. |
| 9 | N/A. |
| 10 | N/A. |

Linking and provisioning logic itself (JIT, domain allowlist, groups, roles): `OIDCLinking` (`:505`), `SAMLLinking` (`:248`), `SAMLRealParser` (`:448`), `ClaimRace` (`:676`).

### Step 6: session creation

| # | Cell |
|---|---|
| 1 | Covered: the replay cases above assert the session row count (one). |
| 2 | N/A: reached only through steps 2-3. |
| 3 | Covered: the cross-request cases above assert zero sessions. |
| 4 | N/A. |
| 5 | Covered: the double-click cases above assert one session. |
| 6 | `Gates` (`:268`): lockout, password-expiry and suspension gates run before the mint. Unit tests only: `TestCompleteSSO_LoginRowRefused_NoSession`, `TestCompleteSAML_LoginRowRefused_NoSession` (`internal/core/sso_login_audit_rows_test.go:101`, `:58`), `TestCompleteSSO_Success_MintsSessionAndAudits` (`sso_complete_success_test.go:23`). |
| 7 | N/A. |
| 8 | `FedHandlers` (`:711`, ReturnTo and open-redirect oracles); `ReturnTo` (`:18`). |
| 9 | N/A as a flaw: the server mints a fresh random token after authentication and never takes one from the client (`mintAuditedLoginSessionFor`, `auth.go:420`); the cookie is set only on success (`handlers/auth.go:134`, `handlers/sso.go:165`, `handlers/saml.go:106`). Checked by `FedHandlers` F1/F2 (`:711`). |
| 10 | N/A. |

### Step 7: logout or SLO

All ten columns: **N/A.** Keyorix has no SAML SLO endpoint, no OIDC `end_session`
and no back-channel logout (`router.go:221-228` lists the only SSO routes;
`internal/saml/provider.go` has no logout binding). The only logout is the local
`POST /auth/logout`, and Keyorix sessions are independent of the IdP session (see
candidate C).

## Status after KSSOCELLS1

`internal/core/sso_state_sequence_test.go` (`TestSSOStateSequence_OIDC`,
`TestSSOStateSequence_SAMLRealParser`) turns ranked items 1-8 below into table cases at
the core level, on the real store and, for SAML, the real parser. Remaining uncovered:
item 9 (browser binding, a product question, candidate A); the same sequences driven
through the HTTP handlers and cookies (still only `FedHandlers`, one callback per
input); Postgres replicas racing one state or one claim (sqlite serialises
the concurrent cases); a fuzz target that mixes these sequences with hostile IdP
material. The cells and the ranked list below are the original audit text; the cell
rows above point to the tests.

## NOT COVERED cells, ranked by security impact

Account takeover and session confusion first. "Harness" is the cheapest existing
target to extend; sizes are S (a flag or oracle on an existing loop), M (a new
sequence mode in an existing target), L (new harness).

1. **Cross-request OIDC pairing** (step 2/3/4, col 3). Invariant: a session is
   minted only if the id_token's nonce equals the nonce stored on the row consumed
   by the presented state, and the token endpoint saw the verifier stored on that
   same row. Harness: `FedHandlers` with two real Begins (it already runs the real
   begin handler and a signing token endpoint). **M.**
2. **Cross-request SAML `InResponseTo` with the real parser** (step 3, col 3).
   Invariant: a response issued for request B presented with RelayState A yields no
   session and no user. Harness: `SAMLRealParser`, decouple the stored nonce from the
   response's `InResponseTo` (today `:345` forces them equal). The `FedHandlers`
   stub ignores request IDs, so it cannot assert this. **S.**
3. **Replay of the same callback/ACS through the real core and store**, OIDC and
   SAML (steps 2, 3, 5, 6, col 1). Invariant: at most one session and at most one
   user row per Begin; the second callback is refused with no cookie. Harness:
   `FedHandlers`, add a repeat-callback flag. **S.**
4. **Duplicate concurrent callback (double click)** (steps 2, 4, 6, col 5).
   Invariant: N concurrent callbacks for one state yield at most one session. Harness:
   `FedHandlers` with goroutines over separate DB connections, or `ClaimRace` with
   the same relay for both logins. **M.**
5. **OIDC first-federation claim race** (step 5, col 5). Invariant: two logins for one
   new subject create one link and one user. Harness: `ClaimRace` extended to drive
   `CompleteSSO`. **M.**
6. **PKCE verifier mismatch** (step 4, col 10). Invariant: the exchange carries the
   verifier stored on the consumed row, and a token endpoint that enforces
   `S256(verifier) == challenge` never issues a token for another row's verifier.
   Harness: `TokenEndpoint`, make the token endpoint verify the challenge. **S.**
7. **SAML state-row expiry** (step 2, col 4). Invariant: an expired SAML row yields no
   session. Harness: `SAMLLinking` (`:248`), seed `ExpiresAt` in the past. **S.**
8. **Out-of-order across protocols** (step 2, col 6). Invariant: an ACS post to an OIDC
   provider and a callback to a SAML provider create no session and burn nothing
   unexpectedly. Harness: `FedHandlers` provider mutation, pick the other protocol's
   provider. **S.**
9. **Browser binding / login CSRF** (step 2, cols 3 and 9). The product now binds the
   state to a browser (candidate A, closed); a sequence with a second actor is not yet
   written. Covered by example in `TestSSOBinding_*`.

## Not-applicable decisions, with the code reason

- **Unsolicited response (SAML).** IdP-initiated SAML is not supported:
  `CompleteSAML` needs a stored RelayState, the config keys that would enable it are
  refused at startup ("keyorix has no SAML assertion-replay cache",
  `docs/operator/startup-refusals.md:249`), and `Provider.AllowIDPInitiated`
  (`internal/saml/provider.go:53`) is unreachable from config.
- **Authorization code reuse.** The code is exchanged only after the state is consumed
  (`CompleteSSO`, `sso.go:249-371`), so the SP presents a code at most once per
  Begin. Rejecting a reused code is the IdP's job, and the SP has no state to assert
  against that the state-replay cells do not already cover.
- **Session fixation.** The token is generated server-side after authentication
  (`mintAuditedLoginSessionFor`, `internal/core/auth.go:420`); no client-supplied
  session id is read at Begin or at the callback.
- **Redirect tampering.** `ReturnTo` is sanitised at Begin and stored server-side;
  `state` and RelayState are lookup keys; the completion URL is operator-configured.
- **SLO/logout.** None exists (step 7).

## Candidate product findings (not fixed, no issues opened)

Severity is left to the owner.

**A. No browser binding of the OIDC `state` or the SAML RelayState (login CSRF /
login-session confusion). CLOSED by CSRF-TAILS-3:** Begin now sets the HttpOnly
`kx_sso_bind` cookie holding the state, and the callback and ACS refuse a request
without it before the state is consumed (`server/http/handlers/sso_binding.go`,
`TestSSOBinding_*`, `INV-HTTP-sso-login-bound-to-begin-browser`). A fuzz target that
presents the state from a second actor is now possible (item 9). The text below
describes the gap as it was when this document was written (line numbers are of that
revision). `BeginSSO` (`internal/core/sso.go:191-228`), `BeginSAML`
(`:394-421`) and the handlers (`server/http/handlers/sso.go:93-115`,
`saml.go:42-64`) set no cookie or other browser-side secret at Begin. The callback
(`handlers/sso.go:119`) and ACS (`handlers/saml.go:69`) accept any holder of a valid
state, and `setSessionCookies` is called on whichever browser delivered it
(`handlers/sso.go:165`, `saml.go:106`). Sequence: an attacker starts a login, signs
in at the IdP as themself, withholds the final redirect, and induces the victim's
browser to load the callback URL with that code and state (or to post the
SAMLResponse and RelayState to the ACS). The victim's browser then holds a session for
the attacker's account. PKCE does not help, because the verifier is stored
server-side. Reasoning is from code reading; it was not exercised against a running
server. Uncovered by every target in this document, since all of them present the
state and the IdP material from the same actor.

**B. Dead capability, design note.** `Provider.AllowIDPInitiated`
(`internal/saml/provider.go:53`) exists and is exercised in `Conditions` (`:38`), but
no config path sets it. Not a defect today; recorded so a future config key does not
enable it without an assertion-replay cache.

**C. Design note: no logout propagation.** There is no SLO, `end_session` or
back-channel logout. Revoking a user at the IdP does not end Keyorix sessions, which
live until their own expiry.

Observed non-gaps: the state is burned on provider mismatch and on exchange failure
(fail closed); the `error` and missing-code callback paths do not consume the state
(`handlers/sso.go:128-138`), which is harmless because the row expires after 10 min.

## Unit tests cited and their status

Run at `bba8fd34e855`, all passing: `TestSSOLoginState_CreateConsumeIsSingleUse`,
`TestConcurrency_ConsumeSSOLoginState_OnlyOneWins`,
`TestConsumeSSOLoginState_LostRaceIsTheSameNotFound`
(`internal/storage/store`); `TestParseResponse_Property_InResponseToBinding`,
`TestNewProvider_Property_IDPInitiatedOffByDefault` (`internal/saml`);
`TestBeginSSO_IncludesPKCES256Challenge`, `TestCompleteSSO_ReplaysPKCEVerifierOnExchange`,
`TestCompleteSSO_OmitsVerifierForPrePKCEState`, `TestCompleteSSO_RejectsSAMLTypedProvider`,
`TestCompleteSSO_Success_MintsSessionAndAudits`,
`TestCompleteSSO_LoginRowRefused_NoSession`, `TestCompleteSAML_LoginRowRefused_NoSession`
(`internal/core`); `TestCompleteSAML_BadRelayState_S13`,
`TestCompleteSAML_EmptyRelayState_S13` (`server/http/handlers`). No unit test was
found that calls `CompleteSSO` or `CompleteSAML` twice with one state; only the
storage-level single-use tests exist.
