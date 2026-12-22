# Temporal properties of the learned auth machine (AUTHFSM-PROPS-1)

The learner (`auth-fsm-learn.md`) produces a Mealy machine of the session API,
committed as `server/http/testdata/auth_fsm_snapshot.json` (`auth-fsm-diff.md`).
This layer states what must be true of that machine as a reviewed list of
properties and decides each one by graph search on it. Nothing is learned in
CI: `TestAuthFSM_Properties` reads the committed snapshot, so it is
deterministic and takes well under a second.

## Pieces

- `internal/fuzzutil/mealy/props.go`: the four property kinds, the state
  selectors, the property file format, and `ConfirmTransitions` (below).
- `server/http/testdata/auth_fsm_properties.json`: the properties. Each has an
  `id`, a plain sentence (`says`) and a citation (`cite`). The parser refuses a
  property without either, unknown fields, and duplicate ids.
- `server/http/auth_fsm_props_test.go`: decides every property and logs the
  table. It also builds the second machine, `account-states`, from the
  same-class-same-effect harness (`auth_fsm_class_oracle_test.go`), so the
  account-state decisions are made once, by the code that already makes them.

## What an observation means (the abstraction)

A state of the learned machine is a class of input words that answer every
continuation alike. An output is `<status>/<label>`:

- status is the class of the symbol's own response (`2xx`, `4xx`, `429`);
- label is what `GET /api/v1/auth/profile` with the client's cookie jar answers
  right after it: `anon` (401), `admin`, `admin+setup` (a restricted session
  with pending setup steps), `imp-bob` (an impersonation session), and
  `+stash` while the client holds the stashed admin cookie;
- `use-pat` answers `<status>=<token principal>/<label>`.

Properties read the label with the pattern in the file (`/([^/]*)$`) and fail
to run if a state is entered with two different labels, so every state has
one label.

The abstraction merges what the probe cannot tell apart. The one that matters
here: `anon` means the profile read was refused, so it covers "no session" and
also "the access token is refused but a refresh can still mint a session". A
forced reset produces the second case: the next probe reads `anon`, and
`refresh` then yields `admin+setup`. That is the restricted session ADR-025
intends ("restricted until changed"), not a revived one. The properties
therefore put no session and a restricted session at the same privilege level
and arm the refresh property on logout only (see the survey below).

## Property kinds

States are chosen by selector terms, intersected: `all`, `init`,
`word <symbols>`, `after <re>` (entered by a transition whose
`"symbol output"` matches), `label <re>`, `on <symbol> <re>`. A selector that
picks no state is an error, so a property cannot hold vacuously.

- `safety-reachability`: from a `from` state, no transition whose
  `"symbol output"` matches `forbid` occurs before one matching an `unless`
  pattern. It is decided by breadth-first search over (state, armed) pairs, so
  every path of every length on the graph is covered.
- `equivalent-effect`: every state chosen by `a` answers every input word like
  every state chosen by `b`, ignoring the `except` inputs. It is decided by a
  breadth-first search for a distinguishing word over state pairs, which is
  complete on the graph. This is the DIFF-1 question (same class, same effect)
  asked of whole futures instead of single probes; the `account-states`
  machine reuses DIFF-1's harness rather than repeating it.
- `reset`: from every `from` state, a `target` state is at most `bound` inputs
  away. It is decided by reverse breadth-first search.
- `monotone`: each label maps to the first matching level; a transition on an
  input outside `allow` must not raise the level. A label no level matches is
  an error.

A violation comes with the shortest input word that shows it (for
`equivalent-effect`, the shortest pair). It is in the learner's replay format,
so `KEYORIX_AUTH_FSM_REPLAY="<word>"` replays it against a live server
(`auth-fsm-learn.md`).

## The bound, in plain words

The graph search has no depth limit: a verdict is exact for the learned
machine. The learned machine is not proven equal to the server, though. The
learner checks its hypothesis against seed words, against the intended model's
disagreement witnesses, and against 2000 fixed-seed random walks of at most 8
symbols, within 60000 queries. A behaviour that shows only after a word those
checks never tried can be missing from the graph, and so from the verdict.
"Holds" means: on the 134-state machine learned at the snapshot's commit,
over the 13-symbol alphabet, no word of any length breaks the property. It
does not mean the server cannot.

Also outside the model:

- account states other than through `forced-reset` and `change-password`.
  Suspension, deprovisioning and pending first login are set in storage. The
  `account-states` machine covers them one step at a time: set a state, then
  ask each credential (own session, an impersonation session the account
  started, its token) to read the profile and the token list. It has no
  "unsuspend then continue" futures, so the suspend-and-restore cycle is not
  checkable. The impersonate-and-restore cycle on the learned machine is the
  checked cycle;
- time (session and token expiry), rate limits (each request has its own
  source address), and more than one client;
- endpoints outside the alphabet. A property about "no data access" is about
  the token list, the token use and the impersonation the alphabet has, not
  every route.

## Determinism

The learner's cache re-observes every shared prefix and re-runs every 200th
query whole; `TestAuthFSM_SULDeterministic` replays the seed words twice in
CI. Neither covers every transition a verdict uses, so
`TestAuthFSM_BaselineAnswersTwice` (on demand, `KEYORIX_AUTH_FSM_LEARN=1`)
replays each state's access word plus every input twice on fresh servers. It
fails on the first answer that differs from the snapshot or from the previous
run (`mealy.ConfirmTransitions`).

## Survey on main and the reviewed weakenings

On the baseline snapshot every property holds. Two first drafts did not, and
were changed in review because the property was too strong, not the code:

- "refresh after a forced reset is refused" contradicted ADR-025: a forced
  reset leaves a restricted session. `forced-reset-blocks-until-change` still
  forbids every full or impersonation session and every token action after a
  forced reset until the password changes.
- `privilege-monotone` had `anon` below `admin+setup`, so the refresh above
  counted as a raise. They now share the lowest level, justified by
  `restricted-session-no-data`.

`restricted-and-blocked-same-data-effect` ignores the holder's own profile
read (own session and token), the cells the setup allowlist serves on purpose.
The impersonation session's profile read is compared, as in DIFF-1.

A restricted account's token may read its own profile (owner decision
2026-12-22, #5907): `restricted-session-no-data` and
`forced-reset-blocks-until-change` accept `use-pat 2xx=admin+setup` and forbid
every other successful token read, plus token creation, revocation and
impersonation. The learned alphabet has no gated read for a token, so a
restricted token that passed one shows there as `2xx=admin` (no pending setup
steps); `restricted-and-blocked-no-data` checks the gated token list itself on
the `account-states` machine. `TestAuthFSM_RestrictedPATPropertiesCatchPlantedDefect`
plants both defects and requires the properties to go red.

## Adding or changing a property

Add an entry with a citation a reviewer can open. Run
`go test ./server/http -run '^TestAuthFSM_Properties$' -v`. A property that
is violated on main and tracked by an issue gets `"known_open": "#<issue>"`:
the test then expects the violation and fails once it is gone, so the mark is
removed with the fix.

To check another snapshot (for example one learned on an older commit for a
red proof), set `KEYORIX_AUTH_FSM_PROPS_SNAPSHOT=<file>`. When a relearned
baseline changes, the properties run against it in the same PR.
