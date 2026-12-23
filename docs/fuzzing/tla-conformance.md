# TLA+ conformance: the owed-audit model as an oracle for the code

The owed-audit design (ADR-112 Amendment 6) has a TLA+ model in
`docs/formal/owed-audit/`. `TestTLAConformance` (`internal/core`) uses that
model as an oracle: it replays traces of the model on the real code and
compares the two after every step.

**A pass proves nothing outside the committed traces.** It says that on these
297 action sequences, with these three requests and this harness, the code
moves through the same abstract states as the model. It is not a proof of the
design and not a proof of the code.

## How it runs

```
scripts/fuzz/tla-traces.sh           # regenerate internal/core/testdata/tla-owed-audit/traces.json
scripts/fuzz/tla-traces.sh --check   # fail if the committed traces are not what the model generates
go test ./internal/core -run '^TestTLAConformance$'
```

`tla-traces.sh` needs Java 11+ and python3, and runs TLC 2.19. It pins and
SHA-256 checks the same `tla2tools.jar` as `run-tlc.sh`, fetched into
`.scratch/tlc/`. The jar is never committed. CI does not run the script; it
replays the committed trace set, which takes about a second on SQLite.

### The trace set

The script exports two configurations with the full state graph
(`-dump dot,actionlabels`):

- `small` (27,242 states, two backfill replicas, no pending-table fault)
- `pendingfault_fixed` (25,717 states, one replica, the pending table can
  refuse writes)

`scripts/fuzz/tla-traces.py` then picks traces from each graph:

- for every ordered pair of consecutive actions (A, B) that occurs, one
  shortest path from the initial state that ends in A then B;
- 24 random walks of at most 12 steps (`random.Random(20261219)`);
- duplicate action sequences are dropped.

Ties are broken by state content and TLC runs with `-fp 0`, so the output is
byte-for-byte deterministic. `--check` relies on that.

The JSON has a header (TLC and tools version, model, configs, seed, variable
order), a shared state table and, per configuration, the traces as
`[action, state index]` steps. A state keeps only the variables the code can
be compared on.

## The adapter (`tla_conformance_adapter_test.go`)

| Model action | Real call |
|---|---|
| `AuditFlip`, `PendingFlip` | toggle store hooks that make `LogAuditEvent` / `CreatePendingAuditEvent` fail |
| `CommitOwed(r)` | a revocation through `runOwedAuditMutation`: delete the user's sessions, owe two rows |
| `QueueLate(r)` | let the `queueOwedRowsLate` transaction run |
| `Evict(r)` | pass the point where the caller evicts its auth cache |
| `SettleRow(r)` | let the next `appendOwedAudit` transaction of `settle()` run |
| `WidenOrWrite(r)` | `withAuditedMutation`: create a session, one row |
| `BreakGlass(r)` | `ActivateBreakGlass` |
| `Retry(r)` | none (the client may call again) |
| `List(w)` / `Write(w)` | one `BackfillPendingAuditEvents` pass, stopped between its list and its claim+append transaction |
| `Crash` | `runtime.Goexit` of every request and replica parked in the owed-audit path; committed rows stay, memory is lost |

Each request and replica runs on its own goroutine and parks at a gate. A gate
is either a store hook placed before the `WithTransaction` of
`appendOwedAudit` or `queueOwedRowsLate` (found from the calling frame), or a
point in the driver (`evict`, `settled`). A step releases exactly one
goroutine and waits until it parks again or ends. So one goroutine runs at a
time, and no transaction is open while a goroutine is parked. The list hook
returns one record per pass, so one pass is exactly one `List` plus one
`Write`.

### The abstraction function

After every step the real state is projected onto these model variables and
compared:

- `auditUp`, `pendingUp`, `flips`, `crashes`
- `pc`, from where the goroutine is parked, or from the result of a synchronous call
- `applied`: the session is gone (revoke), a session exists (widen), an activation exists (break-glass)
- `inForce`: the eviction ran, or the process crashed after the commit
- `chain`: the audit rows after a watermark, in id order, each mapped to its `<<r, i>>` by a tag in its description (break-glass rows by event type and user)
- `pending`: in id order, decoded, with its break-glass request
- `bgDegraded`, `bgSettled`: from the activation
- `lostLogged`, `riskLogged`: from the `SECURITY` log lines
- `wk`: the record a parked replica listed

A row the mapping does not recognise shows as `[-1 -1]` and fails the
comparison. At the first difference the trace stops. The failure message
prints the trace prefix, the differing fields and both states.

## What the comparison does not cover

Everything the model leaves out (its README, "What the model does not
cover"): hashes, durability levels, time, payload decoding, lost commit
acknowledgements, database isolation. Beyond that:

- **Not compared:** `sink`, `nextId`, record ids (only their order), `effLog`
  and the ghost variables. `VerifyAuditChain` is not run per step.
- **Only part of the model is replayed.** Only the three-request mix of the two
  small configurations is exported. The mixed request
  (`CommitRemainder`/`MixedWhole`) and `wide*`/`pendingfault_rest` are not;
  their graphs are millions of states.
- **One synthetic revocation.** The revocation is the `users.go` shape (sessions
  deleted, two rows), not every revoking caller. The grant is a session insert
  through `withAuditedMutation`, not a role grant.
- **SQLite, one process.** A crash is an in-process goroutine kill, and the
  replicas share one `*gorm.DB`. Postgres and real multi-process concurrency
  are covered elsewhere (cross-replica and PG tests), not here.
- **Gate granularity.** An interleaving inside one transaction cannot be
  expressed, because the gates sit between transactions.
- **Code-to-model only.** The reverse direction (a fuzz target driving a Go
  reference model checked against TLC, so that code behaviour outside the
  exported traces is checked) is not built yet.

## Mismatches found and how they are classified

Each mismatch on main is one of:

- a **code defect**: the code does what the design forbids;
- a **model gap**: the model is wrong about the code, and is fixed in
  `docs/formal` with a `MODEL FIX` label;
- an **abstraction artefact**: the adapter is wrong.

The first replay had one mismatch, a model gap. `SettleRow` asked the audit
log before checking the claim. The code claims first. The model is fixed and
labelled (Findings 6 in the model README); the state counts and verdicts are
unchanged. On the regenerated trace set all 297 traces pass.

## Showing the oracle can fail

Each check below was made in a scratch clone, never in this repository:

- Planted the model's seeded bugs `claim_split`, `backfill_any_order` and
  `widen_owed` in the code. In each case the replay fails within 2 to 3 steps.
- Ran the replay on the commit before RD-TLA-OWED-FIX-1 (the model's
  `late_after_wait`). It fails on the pending-fault traces and passes `small`.

`mixed_fail_closed` cannot be shown this way, because the mixed request is not
in the exported configurations.
