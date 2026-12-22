# Learner sequences as authenticated scenarios for a DAST tool (LEARNER-ZAP-1)

The auth state-machine learner (`auth-fsm-learn.md`) and the ADR-temporal claim
table (`adr-temporal.md`, `adr-temporal-claims.tsv`) found which event orders
matter: "revoked, then access", "logout, then replay the old session", "suspend,
then use the PAT". A network-level scan that only sends each request once, with
one fixed login, never produces those orders. This exports them as ordered HTTP
scenarios that a DAST tool (ZAP or any other) or a plain replayer can run.

No ZAP installation is needed or assumed: the scenarios are tool-neutral JSON.

## Files

| Path | What it is |
|---|---|
| `internal/fuzzutil/zapscenario/` | Library: alphabet -> request shape, exporter, and the replay interpreter |
| `scripts/fuzzing/learner2zap/` | Command: `export` and `replay` |
| `docs/fuzzing/zap-scenarios/*.json` | The exported scenarios (generated, committed, drift-checked) |
| `docs/fuzzing/zap-scenarios/model-sequences.tsv` | Access sequence to each state of the reviewed intended model, with the model's observation per step (generated) |
| `docs/fuzzing/zap-scenarios/NON-EXPORTABLE.tsv` | Sequences that cannot be expressed over HTTP, with the reason (generated) |
| `server/http/zap_scenarios_test.go` | Drift check, in-process replay self-check, red proof |

`AT-*` scenarios come from claim-table rows (27 expressible), `MS-*` from the
model's states (179, one per reachable state of the reviewed model).

## Alphabet: event -> request

`${...}` are placeholders; the runner supplies them (see "Principals"). `jar` is
the cookie jar the step uses: `main` is the browser session of `user-a`,
`other` a second device of `user-a`. A state-changing request on a jar adds the
CSRF header from the jar's CSRF cookie. Source: `fsmClient.act/step` in
`server/http/auth_fsm_learn_test.go` and `adrRun.adrStep` in
`adr_temporal_replay_test.go`; `zapscenario/alphabet.go` mirrors them and the
replay self-check fails if they drift.

| Event | Request | Body | Credential |
|---|---|---|---|
| `login-ok` | `POST /auth/login` | `{"username","password"}` correct | none; captures `data.mfa_challenge` |
| `login-bad` | `POST /auth/login` | wrong password (`${BADPASSWORD:user-a}`) | none |
| `mfa-ok` | `POST /auth/mfa/verify` | `{"mfa_challenge":"<captured>","code":"${TOTP:user-a}"}` | jar `main` |
| `mfa-fail` | `POST /auth/mfa/verify` | same with `${BADTOTP:user-a}` | jar `main` |
| `refresh` | `POST /auth/refresh` | none | jar `main` |
| `logout` | `POST /auth/logout` | none | jar `main` |
| `impersonate` | `POST /api/v1/admin/impersonate` | `{"user_id":${ID:user-b}}` | jar `main` |
| `restore` | `POST /api/v1/auth/end-impersonation` | none | jar `main` |
| `forced-reset` | `POST /api/v1/users/${ID:user-a}/require-password-reset` | none | `Bearer ${TOKEN:ops}` |
| `suspend` | `POST /api/v1/users/${ID:user-a}/suspend` | none | `Bearer ${TOKEN:ops}` |
| `suspend-bob` | `POST /api/v1/users/${ID:user-b}/suspend` | none | `Bearer ${TOKEN:ops}` |
| `change-password` | `POST /api/v1/auth/change-password` | `{"current_password","new_password"}`; on 2xx the new password becomes `user-a`'s | jar `main` |
| `pat-create` | `POST /api/v1/auth/tokens` | `{"name"}`; captures `data.token`, `data.pat.id` | jar `main` |
| `pat-revoke` | `DELETE /api/v1/auth/tokens/<captured id, else 999999>` | none | jar `main` |
| `list-tokens` | `GET /api/v1/auth/tokens` | none | jar `main` |
| `use-pat` | `GET /api/v1/auth/profile` | none | `Bearer <captured PAT, else a fixed non-token string>` only |
| `other-login` | two steps: `login-ok` then `mfa-ok` on jar `other` | | |
| `use-other` | `GET /api/v1/auth/profile` | none | the `kx_session` cookie of jar `other` only |
| `use-old-session` | `GET /api/v1/auth/profile` | none | the first `kx_session` value jar `main` ever held, replayed |
| `probe` | `GET /api/v1/auth/profile` | none | jar `main` (added after a step that asserts `probe`) |

The learner's alphabet is the first 13 events through `use-pat`; `forced-reset`
.. `suspend-bob`, `list-tokens`, `other-login`, `use-other`, `use-old-session`
are the replay additions of the learner and the claim harness.

### Principals (placeholders; a scenario file never holds a credential)

| Principal | Placeholders | Meaning |
|---|---|---|
| `user-a` | `${USER}`, `${PASSWORD}`, `${BADPASSWORD}`, `${NEWPASSWORD}`, `${TOTP}`, `${BADTOTP}`, `${ID}` | the subject: an admin with TOTP enrolled |
| `user-b` | `${USER}`, `${ID}` | impersonation and `suspend-bob` target, default grants only |
| `ops` | `${TOKEN:ops}` | an operator session token holding the subject's global roles; it drives `forced-reset`, `suspend`, `suspend-bob` |

Session cookies, the MFA challenge and the PAT are runtime captures
(`${CAPTURE:name|default}`), never inputs. `command replay` reads the values from
`LEARNER_ZAP_<KIND>_<PRINCIPAL>` environment variables (header of
`scripts/fuzzing/learner2zap/main.go`).

## Expected outcome per event

Each step may carry an `expect` assertion. What each source states:

- **Claim scenarios (`AT-*`)** assert the claim's `expected` cell on the **last**
  step only: `allow` (2xx), `deny` (4xx or 429), `code=NNN`, `probe=<label>` (an
  extra `GET /api/v1/auth/profile` on jar `main` after the step; label as in the
  learner: `anon`, `admin`, `admin+setup`, `imp-bob`, `+stash` suffix),
  `as=<label>` (the label of the step's own response). Earlier steps are
  setup and assert nothing: the table says nothing about them.
- **Model scenarios (`MS-*`)** assert **every** step against the reviewed intended
  model's output for it: the exact status class (`2xx`, `4xx`, `429`) and the
  probe label after it (`use-pat` also the `as` label). These come from the
  model, not from observing the server.
- **Audit effect: nothing.** Neither the learner (it observes status class and
  who-am-I only) nor the claim table (no row asserts an audit row for an
  expressible sequence) states an audit effect. Rows that do (AT-112-03..05,
  AT-118-01) are not expressible (`NON-EXPORTABLE.tsv`). Each scenario says so in
  its `audit` field. Do not read a green replay as an audit result.

Claim status carries over: a scenario with `claim_status` other than `enforced`
(`AT-102-06` known-open) is expected to FAIL on this
tree, like the table's own replay.

### Model scenarios after `forced-reset`

Model scenarios that reset a held session with `forced-reset` hold on the live
tree like every other: a restricting account change clears the REST auth cache
entry instead of writing a negative one (#5780), so the next request reads the
restricted session (`admin+setup`) the model predicts. Until that fix they read
401 for 10 s and were exported as `known-open`.

The exception is a `forced-reset` applied while impersonating: the model keeps
the impersonation (`imp-bob`), the server refuses the impersonation session of a
restricted admin (`anon`, `ReauthorizeImpersonation`). Those scenarios are
`known-open` (#5906); the self-check requires them to keep failing, and to fail
AT the `forced-reset` step, so they cannot hide another divergence.

## Running

Export (the committed files are what this produces):

```
go run ./scripts/fuzzing/learner2zap export -out DIR
```

Replay against a local server, directly or through a proxy such as ZAP's:

```
LEARNER_ZAP_USER_USER_A=... LEARNER_ZAP_PASSWORD_USER_A=... LEARNER_ZAP_TOTPSECRET_USER_A=... \
LEARNER_ZAP_ID_USER_A=... LEARNER_ZAP_USER_USER_B=bob LEARNER_ZAP_ID_USER_B=... \
LEARNER_ZAP_TOKEN_OPS=... LEARNER_ZAP_BADPASSWORD_USER_A=... LEARNER_ZAP_NEWPASSWORD_USER_A=... \
go run ./scripts/fuzzing/learner2zap replay -base http://127.0.0.1:8080 \
    [-proxy http://127.0.0.1:8090] docs/fuzzing/zap-scenarios/AT-027-02.json
```

Notes for a live server: every MFA code waits for the next 30 s step (so
`mfa-ok` scenarios take about 30 s each); login-lockout scenarios (`login-bad`,
`mfa-fail`) assume the learner's 2-attempt lockout (the `preconditions` field),
and a server with the default policy gives a different class; run against a
throwaway instance. `replay` warns on stderr when `-base` is plain `http` to a
host that is not loopback, because real passwords and the ops token are sent
(`TestCleartextWarning`), and refuses a scenario file with a step path that does
not start with `/`, holds any placeholder in the path other than an identifier
(`ID`, `USER`, `SEQ`, or a `CAPTURE` whose name ends in `_id`), names an unknown
jar (`TestParseScenarioRejectsUnsendableSteps`), or uses a placeholder kind the
runner does not define in any field (`TestParseScenarioRejectsUnknownPlaceholderKinds`).
The live environment resolves only the kinds the runner defines, so the TOTP
seed is never a placeholder value (`TestLiveEnvNeverResolvesTheTOTPSeedAsAPlaceholder`).

For ZAP's own scripting, each step maps to one request in a Zest script or an
HTTP Sender / authentication script: send `method`, `path`, `body` with the
`Content-Type: application/json` header; take cookies from ZAP's session; take
`capture` values from the JSON response (`json:data.token`) or cookie; assert
`expect` in a script rule. The replay command through `-proxy` gives ZAP the same
traffic without scripting, so its passive scan and active rules see the sequences.

## Self-check

`TestZapScenarios_Replay` replays every exported scenario over HTTP against the
auth-FSM tests' in-process server (fresh SQLite world, fake clock, 2-attempt
lockout) and requires each to behave as its status says.
`TestZapScenarios_ExportMatchesCommitted` regenerates everything and fails if a
committed file differs (`KEYORIX_ZAP_UPDATE=1` rewrites).
`TestZapScenarios_ReplayOverRealClient` sends one scenario through a real
`*http.Client` to a loopback server, the path `replay` uses (the in-process
replay never goes through a client).
`TestZapScenarios_RedProof` wraps the router so that PAT revocation, or
`POST /auth/logout`, answers 200 and does nothing; the scenarios that depend on
the revoke (AT-027-02) and on the logout (AT-112-01, AT-115-01) must then fail,
and unrelated ones (AT-034-04, AT-027-01, AT-027-03) must still pass. Watched
failing: with the plant switched to match nothing the red proof fails
("AT-027-02: scenario still holds ... it does not guard that behaviour").

What this does NOT verify: that the exported shapes equal what ZAP would send
(it is the same interpreter, not ZAP); audit rows; time-dependent behaviour;
per-IP limits (every in-process request has its own source address); the
state-space beyond the model's shortest access word per state.

## Not exportable over HTTP

Generated list: `zap-scenarios/NON-EXPORTABLE.tsv` (23 sequences).

- **Internal clock jumps** (`clock-4m`, `clock-6m`, `clock-25h`): the test moves
  the server's injected clock (`SetClockForTesting`) and drops the auth cache; a
  deployed server's clock cannot be moved over HTTP. Rows AT-034-07, AT-034-08,
  AT-027-04. (A live runner could wait real time: 4 min and 6 min for the MFA
  challenge are feasible; 25 h is not.)
- **`cache-expire`**: drops in-process auth-cache entries to stand for the 10 s
  negative-cache TTL; no request does that (a real 10 s wait approximates it).
  Row AT-112-02.
- **Admin CLI and non-HTTP steps** named by the claim table as `NOT EXPRESSIBLE`:
  issue a setup link, machine identity and token, federated machine login,
  passkey login and ceremony, dynamic-secret lease, restricted-PAT mint, owner
  demotion, machine-token issue, connector grant, secret suspension, SAML
  assertion, source-address change, and the audit-write outage and
  audit-observation rows. Each needs an actor or a fault the replay driver does
  not have, not an HTTP request.
- **SSO** (external IdP) is outside the learner's alphabet.
