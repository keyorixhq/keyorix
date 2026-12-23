# Auth state machine snapshot and diff (AUTHFSM-DIFF-1)

Turns the learned auth state machine ([auth-fsm-learn.md](auth-fsm-learn.md))
into a regression oracle: each learn is recorded as a canonical snapshot and
compared with the committed baseline, so a change in what the auth API accepts
after a sequence of steps shows up as a list of changed transitions.

## Pieces

- `internal/fuzzutil/mealy/snapshot.go`
  - `NewSnapshot` records a machine as deterministic JSON: minimised, reachable
    states only, each state named by a hash of its output row (refined by its
    successors only where two rows are equal), a shortest access word per
    state, one transition per symbol, the alphabet, the probe list, the tool
    version and the commit. `hash` covers the alphabet, probes and machine but
    not tool or commit, so relearning an unchanged system on a new commit keeps
    the hash. Isomorphic machines give identical bytes whatever numbering the
    learner used.
  - `ParseSnapshot` refuses a snapshot whose hash does not match its content (a
    hand edit) or whose format it does not read.
  - `DiffSnapshots` and `WriteSnapshotDiff` list the changes, grouped by symbol.
- `server/http/testdata/auth_fsm_snapshot.json`: the baseline.
- `server/http/auth_fsm_snapshot_test.go`
  - `TestAuthFSM_SnapshotBaselineMatchesHarness` (every CI run): the baseline
    parses and was learned over the harness's current alphabet and probes.
  - `TestAuthFSM_SnapshotUpToDate` (`KEYORIX_AUTH_FSM_LEARN=1`, minutes):
    relearns and fails with the diff when the machine differs.
  - `TestAuthFSM_SnapshotCompare` (`KEYORIX_AUTH_FSM_SNAPSHOT_NEW`, optional
    `KEYORIX_AUTH_FSM_SNAPSHOT_OLD`): diffs two snapshot files, no learning.
- `scripts/fuzz/auth-fsm-diff.sh`: the driver for all of the above.

## Reading a diff

Behavioural changes are found by walking both machines together from the
initial state; each is reported once, at the first input where the outputs
differ, with a replay word (feed it to `TestAuthFSM_Replay` via
`KEYORIX_AUTH_FSM_REPLAY`) and the number of reachable state pairs that show
the same change.

| class | meaning |
|---|---|
| `now-accepted` | refused in the baseline, accepted now after the same sequence: something is authorised that was not. Review first. |
| `now-refused` | accepted in the baseline, refused now: something that worked no longer does. |
| `changed-output` | same accept/refuse decision, but the answer or the session observed after it differs. |
| `added` | transition of a state the baseline does not have. |
| `removed` | transition of a baseline state no sequence reaches any more. |
| `retargeted` | same state and answer, the input now leads to another state. |

A state is named by its outputs, so a change of one output renames that state:
expect its transitions to appear as `removed` plus `added` next to the
behavioural change that explains them.

## Running

```sh
scripts/fuzz/auth-fsm-diff.sh                    # relearn, diff against the baseline (exit 1 on a change)
scripts/fuzz/auth-fsm-diff.sh --compare OLD NEW  # diff two snapshot files
```

A run takes about 7 minutes on an otherwise idle laptop (seed 1, query budget
60000, about 36000 queries used) against a 10-minute wall-clock cap: run it
alone, since a concurrent `go test` run can push it over the cap. The
script builds the test binary once and keeps the snapshot, the diff and the
learn log under `.scratch/auth-fsm-diff/`. An incomplete learn (budget or
wall-clock cap reached) exits 2 and writes no snapshot: a truncated machine
would show changes the system did not make.

## Updating the baseline

Update only when the diff is explained by an intended change:

1. Run `scripts/fuzz/auth-fsm-diff.sh` and read the diff. Every `now-accepted`
   entry needs a reason; replay its word to confirm it.
2. If the intended model (`auth_fsm_intended_test.go`) should change too, change
   it in the same PR.
3. Run `scripts/fuzz/auth-fsm-diff.sh --update`, then commit
   `server/http/testdata/auth_fsm_snapshot.json` with the change and paste the
   diff summary into the PR body.

A change to the alphabet or the probes (`authFSMInputs`, `authFSMProbes`, what
`fsmClient.step` observes) makes snapshots incomparable:
`TestAuthFSM_SnapshotBaselineMatchesHarness` fails until the baseline is
relearned with `--update`. A learner change that can change the learned
machine bumps `mealy.ToolVersion`.

## Two cheap oracles on the same harness

Both run in every CI pass (well under a second each), without learning.

- `TestAuthFSM_SameClassSameEffect` (`server/http/auth_fsm_class_oracle_test.go`):
  account states fall into classes by the predicate that refuses them
  (active; restricted: `pending_first_login`, `password_reset_required`;
  blocked: `suspended`, `deprovisioned`). Three credentials are obtained while
  the account is active: its own session, an impersonation session it started
  and a personal access token. The account is then moved to each state and two
  probes run on the storage path: the profile and a gated read. Every member of
  a class must decide alike. A derived credential must be decided like the
  account's own session, except the rows of `authFSMClassExceptions`, each with
  its reason. A row nothing needs any more fails the test.
- `TestAuthFSM_PathConsistency` (`server/http/auth_fsm_path_oracle_test.go`)
  and `TestAuthFSM_PathHTTPCacheAgreesWithGRPC`
  (`server/http/auth_fsm_path_transport_test.go`): one session is asked three
  ways after a sequence of account changes. The three are HTTP from the auth
  cache, HTTP after its cache entry is dropped, and gRPC (no token cache). All
  must agree on whether the session authenticates, with no tolerated
  disagreement: a restricting change (`password_reset_required`,
  `pending_first_login`) clears the cache entry instead of tombstoning it, so
  the cache path no longer refuses for `invalidTokenTTL` (#5780). The
  transport test uses only long-standing APIs, so it also runs on older
  commits.
- `TestAuthFSM_PathConsistencyAcrossReplicas`
  (`server/http/auth_fsm_path_replica_test.go`): a warm session or PAT, then a
  forced reset, a suspension, both, a revocation of the credential or a role
  removal, made by this replica (its eviction reaches the cache) or by a second
  core on its own database connection with no cache wiring (nothing evicts
  this replica's entry). The cached HTTP status must equal the storage HTTP
  status exactly, and agree with gRPC; suspension and revocation are refused
  everywhere.

## What it does not do

- The learned machine is a lower bound (see auth-fsm-learn.md): a behaviour no
  query reached is in neither snapshot.
- Relearning is on demand, not part of the default CI run.
