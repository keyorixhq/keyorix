# Auth state machine: transport and backend differential

The learner of [auth-fsm-learn.md](auth-fsm-learn.md) answers "what does the
server do after this sequence of account events". This differential asks the
same question once per door (REST and gRPC) and once per storage backend
(SQLite and PostgreSQL), learns one Mealy machine per run and compares them
with `mealy.Diff`. Who may read a secret after a sequence of events must not
depend on the door or the database, except for the rows of
[`transport-diff-allowlist.d/`](transport-diff-allowlist.d/README.md) (one file per row).

Code: `server/http/auth_fsm_transport_test.go`, built on the learner harness in
`server/http/auth_fsm_learn_test.go`.

## Events and doors

The gRPC API has no authentication service. It accepts bearer credentials
(session tokens, personal access tokens, machine tokens) that were minted over
REST, and has no RPC for login, MFA, refresh, logout, impersonation, password
change, personal access tokens or the account-state transitions. So the
account events are driven over REST in both machines, and only the
observation changes door.

| Event | Driven by | gRPC equivalent |
|---|---|---|
| `login-ok`, `login-bad` | REST | NOT EXPRESSIBLE: no login RPC |
| `mfa-ok`, `mfa-fail` | REST | NOT EXPRESSIBLE: no MFA RPC |
| `refresh` | REST | NOT EXPRESSIBLE: no session refresh RPC |
| `logout` | REST | NOT EXPRESSIBLE: no logout RPC |
| `impersonate`, `restore` | REST | NOT EXPRESSIBLE: no impersonation RPC |
| `forced-reset` | REST | NOT EXPRESSIBLE: `UserService` has no require-password-reset RPC |
| `change-password` | REST | NOT EXPRESSIBLE: no password change RPC |
| `pat-create`, `pat-revoke` | REST | NOT EXPRESSIBLE: no personal access token RPC |
| `suspend`, `reactivate` | REST | NOT EXPRESSIBLE: `UserService.UpdateUser` sets `active`, which is not the account state of ADR-025 |
| `use-pat` | door under test | expressible: every observation uses the token on the door |
| `deactivate`, `activate` (new) | door under test | `PUT /api/v1/users/{id}` `active` / `UserService.UpdateUser` `active` |
| `role-grant`, `role-remove` (new) | door under test | `POST`/`DELETE /api/v1/user-roles` / `RoleService.AssignRole`/`RemoveRole`, a role without permissions in another project |

Of the learner's 13 events, one (`use-pat`) is expressible on both doors; the
other 12 are REST only (`TestAuthFSM_TransportAlphabetClassified` logs the
count). The four events added here exist on both doors, so each
machine drives them through its own door. The table is `transportNotExpressible` in the test.

The transport alphabet is 16 events: the learner's alphabet without
`login-bad` and `mfa-fail` (lockout counting happens at the login door only)
and without `use-pat` (now part of every observation), plus `suspend`,
`reactivate`, `deactivate`, `activate`, `role-grant` and `role-remove`.

**A run learns 12 of them by default: `impersonate`, `restore`,
`role-grant` and `role-remove` are left out.** With impersonation, the two
learners do not finish inside the 10 minute cap (the stashed admin session
roughly doubles the states), and the second machine stops incomplete. The
role events are exercised on every test run by a seed flow of
`TestAuthFSM_TransportSeedsAgree` instead of by learning.
`KEYORIX_AUTH_FSM_INPUTS` selects any subset, including all 16, for a longer
run without the cap guarantee.

## Observation

Each event outputs `<event class>/s=<session probe>,p=<token probe>`:

- the status class of the event's own request (`2xx`, `4xx`, ...);
- the probe: read one secret owned by the subject with each credential the
  client holds (`s`: the current session token, `p`: the last personal access
  token; `-` when none is held), on the door under test, as a bearer token on
  both doors.

The probe outcome is the decision class, not the body: `allow`, `unauth`
(401 / `Unauthenticated`), `forbidden` (403 / `PermissionDenied`), `notfound`
(404 / `NotFound`), `throttled` (429 / `ResourceExhausted`) or `other-…`.
ADR-096 §4 fixes the pairs 403 = `PermissionDenied` and 404 = `NotFound`.

## Post-checks

Two checks run after learning, on every state of each learned machine (the
access word of the state is replayed, then the check runs), not as part of
the observation, so that the extra principals do not multiply the state count:

- **Identity swap.** When the subject may read its secret in that state, the
  same read is repeated as bob (no roles) and as carol (`secrets.read` on
  another project). Both must be refused (`forbidden`).
- **Existence.** For bob and carol, the refused existing secret and an id no
  secret has must answer in the same class (ADR-096: 403 for both, on both
  doors). The subject is a global holder of `secrets.read`, for whom ADR-096
  allows a real 404, so it is exempt. Only the status class is compared; body
  shape and timing are not.

An accepted exception is an allowlist row with pair `identity-<door>` or
`existence-<door>` and the principal as the input.

## Running

```sh
go test -c -o "$TMPDIR/http.test" ./server/http
cd server/http
# door differential, both learners under one 10 minute cap
KEYORIX_AUTH_FSM_TRANSPORT=1 "$TMPDIR/http.test" -test.run TestAuthFSM_TransportDiff -test.v -test.timeout 20m
# backend differential (needs a PostgreSQL server)
KEYORIX_AUTH_FSM_BACKEND=1 KEYORIX_TEST_PG_DSN=postgres://... "$TMPDIR/http.test" -test.run TestAuthFSM_BackendDiff -test.v -test.timeout 20m
```

`KEYORIX_AUTH_FSM_INPUTS=a,b,c` restricts the alphabet. Every run starts
with the same oracle settings: seed 1, 1500 random walks of up to 8 events,
the seed flows of `transportFSMSeeds`, the first machine used as the
reference of the second.

Every difference (transition, extra state and missing state) is replayed on
fresh worlds of both systems. A difference that does not replay is reported
as a learner artefact. For a replay that differs, EVERY differing position of
the word needs its own allowlist row: an accepted row at one position hides
nothing after it, and an extra or missing state is not skipped as a
consequence of another difference. A row is keyed by pair, input, reference
output and other output, and carries a class (`intended`, `known-open`,
`artefact`) and a citation. A learner that stops incomplete or finds a
nondeterministic word fails the run unless
`KEYORIX_AUTH_FSM_ALLOW_INCOMPLETE=1` is set.

Always on: `TestAuthFSM_TransportAllowlistWellFormed`,
`TestAuthFSM_TransportAlphabetClassified` (every event is either driven by
the door under test or NOT EXPRESSIBLE with a reason, never both),
`TestAuthFSM_TransportSULDeterministic` (each seed flow answers alike three
times per door) and `TestAuthFSM_TransportSeedsAgree` (the seed flows answer
alike on both doors at every position, apart from allowlisted rows) and
`TestAuthFSM_TransportOracleChecksEveryPosition` (two fake doors: an
allowlisted difference does not hide a later, unallowlisted one).

## Backend

The PostgreSQL world is seeded once into a template schema. Before each query
a second, working schema is restored from it in one round trip: TRUNCATE,
a copy of every table in foreign-key order, then the sequences.
`system_metadata` is copied last as an upsert, because copying the role tables
fires the role-permission generation trigger, which writes a row there. The
test is skipped when `KEYORIX_AUTH_FSM_BACKEND` or `KEYORIX_TEST_PG_DSN` is
unset. The backend machines are learned over REST only.

**The backend run uses its own, smaller default alphabet** (8 events:
`login-ok`, `mfa-ok`, `pat-create`, `pat-revoke`, `suspend`, `reactivate`,
`role-grant`, `role-remove`). The restore before each PostgreSQL query makes a
query far slower than on SQLite, and the 12-event transport default does not
fit the 10 minute cap there. Refresh, logout, password events and
`active`-flag changes are therefore compared across backends only by a run
naming them in `KEYORIX_AUTH_FSM_INPUTS`.

## What it does not show

- **Impersonation and role changes are not in the default learned
  alphabet** (see above). A door difference that needs an impersonation
  session, or a role change at a point no seed flow reaches, is found only by
  a run with `KEYORIX_AUTH_FSM_INPUTS` naming those events.
- **Only the shared alphabet is compared.** 12 of the 13 learner events have
  no gRPC form, so a gRPC defect in an RPC this alphabet never calls (for
  example a credential-minting RPC) is out of reach. The probe is one read of
  one secret.
- **Only states the doors can reach.** A suspended user cannot create a
  personal access token over either door, so a sequence that needs one
  (as in the core-level fuzzer behind #2402) is not expressible here. The
  role-removal shape of #2402 is.
- **The observation is an abstraction.** Two responses in the same class are
  equal here, even when bodies, headers or messages differ, and timing is not
  observed.
- **Learning is incomplete by nature.** A learned machine is a lower bound:
  a behaviour no query reached is in neither machine, so an empty diff means
  "no difference found within this budget", not "no difference". A run that
  stops on its deadline says `complete=false`.
- **The limits of the learner apply** (auth-fsm-learn.md): per-IP limits,
  expiries and SSO are not modelled, and the auth cache runs on real time, so
  inside one query a negative cache entry always holds.
- **Per-IP limits.** Every REST request and every gRPC call has its own source
  address (the gRPC calls through a trusted-proxy header), so the failed-token
  limiters never fire.
