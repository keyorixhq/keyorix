# Concurrent-pairs oracle (ORACLE-RACE-2)

Class: races, atomicity and check-then-act. Two or more operations that run
concurrently on the same state must give results that SOME sequential order
explains (linearizability), and the state they leave must satisfy the same
sequential model. This note lists the operation pairs where order matters, the
invariant of each, and what a wrong result looks like; it says which pairs the
harness covers and which are left.

Not to be confused with `oracle-race-inventory.md` (ORACLE-RACE-ARITH-1), which
inventories where the Go race detector runs.

## Where it lives

- Checker: `internal/fuzzutil/linearize` (test-only). A goroutine-safe recorder
  (one history per register key, call/return timestamps taken right around each
  operation), `Check` (porcupine's search with a timeout; a timeout is
  Inconclusive and logged, never a pass or a failure), a readable violation
  report, and three models:
  - **Set**: one key, present or absent. `create` answers created/exists,
    `delete` deleted/absent, `probe` present/absent.
  - **Decision**: a request that leaves `pending` exactly once. `approve` and
    `reject` answer ok/refused; `grant?` must answer granted exactly while the
    state is approved; `state?` reads the stored state.
  - **Revocable**: a credential live until the first revoke. `revoke` answers
    revoked (or absent once already revoked); `use` must be denied after the
    first revoke took effect.

  Every model rejects an outcome it does not name (`linearize.Unexpected`): an
  untyped error, an unexpected status or a row count above one is not a result
  of any sequential run. Unit tests plant a non-linearizable history for every
  model (two creates both win, a lost create, a read after a delete returned, a
  double delete, both decisions win, a grant seen from a lost approval, a use
  after revoke).
- Harness: `FuzzConcurrentOpsLinearizable` (`server/http`), extended rather than
  duplicated. `concurrent_pairs_linearizable_test.go` adds pair registers on the
  same world, program decoder (goroutine count, per-op Gosched, GOMAXPROCS from
  {2, 4, NumCPU}, `KEYORIX_CL_GOMAXPROCS` to pin it) and backends (SQLite with
  the production pool; Postgres when `KEYORIX_TEST_PG_DSN` is set). The fuzz
  target runs one pair register per input after its own registers.
- After the goroutines finish, each register records final-state probes; they
  are ordered after every operation, so the final state is held to the model.
- `TestConcurrentPairsLinearizable` runs every register over deterministic
  seeded schedules: `KEYORIX_CP_SCHEDULES` (default 4) schedules per register,
  capped by `KEYORIX_CP_SECONDS` (default and maximum 60). It logs
  `register=<name> schedules=<n> elapsed=<d>`.
- A known-open shape is tolerated only through a register's `knownOpen`
  fingerprint: a second, wider model that explains exactly that shape. A
  violating history it does not explain still fails.

## Pairs

| Pair | Invariant | Observable wrong result | Coverage |
|---|---|---|---|
| grant/revoke vs permission-checked read | a read sees the grant exactly while it is in force | read allowed after the revoke returned | existing: `grantReg` |
| rotate vs read | a read returns the current version's value | an older value after a rotation returned | existing: `rotateReg` |
| session revoke vs use | a token is refused after its revoke returned (cache included) | an authenticated read after the revoke | existing: `sessionReg` |
| PAT revoke vs use (HTTP, cache warmed) | as above, for a personal access token revoked through `DELETE /api/v1/auth/tokens/{id}` | a 200 after the revoke returned; a second revoke that is neither success nor not-found | new: `pat-revoke-use` |
| user create vs create (unique username) | exactly one create succeeds; the others answer the typed duplicate refusal; one row | two successes, a raw constraint error, two rows | new: `user-create-dup` |
| secret create vs create (unique name in an environment) | as above; the loser answers `ErrSecretAlreadyExists` or the index's `ErrDuplicateSecretName` | as above | new: `secret-create-dup` |
| secret delete vs read vs list | after the delete returned, neither a read nor a list shows the secret; one delete succeeds | a read or list hit after the delete; two successful deletes | new: `secret-delete-read-list` |
| access request approve vs reject (grant probe) | exactly one decision wins; the grant is visible exactly when approved | both win; a grant visible from an approval that lost | new: `access-request-approve-reject` |
| access request create vs create (one pending per user and project) | at most one pending request | two pending rows | new: `access-request-create-dup` (known-open #5781) |
| version create vs create | version numbers unique and dense; contention answers the typed sentinel | duplicate version number, untyped error | existing outside the harness: `internal/core/secret_version_contention_test.go` |
| invitation accept vs expire/revoke | an accept that wins leaves a member; a revoke that wins leaves no account | an account with no membership, or membership on a revoked invitation | remainder |
| lease issue vs revoke | no lease is usable after the revoke returned; a lease issued after it is refused | a usable lease after the revoke | remainder |

## Running

    go test -c -race -o "$TMPDIR/http.test" ./server/http
    cd server/http
    KEYORIX_CP_SCHEDULES=100000 KEYORIX_CP_SECONDS=60 "$TMPDIR/http.test" \
        -test.run '^TestConcurrentPairsLinearizable$' -test.v

A failure prints `NOT LINEARIZABLE: register "<name>" (<backend>)` and every
operation with its client and `[call,return]` interval in nanoseconds.

## Remainder

- Registers for invitation accept vs expire/revoke and for lease issue vs
  revoke (Set and Revocable models fit both; each needs its own fixture).
- A Postgres pass of the pair registers in CI (needs a DSN in the job).
