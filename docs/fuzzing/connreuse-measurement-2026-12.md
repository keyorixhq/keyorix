# Connection reuse in the hostile-server fuzz harnesses: measurement (2026-12)

Question: how much execution speed does a connection-per-input harness in
`fuzz/thirdparty` lose against one that keeps its connection, and is a change worth making?

This page records the method, the classification and the verdict. It carries no
throughput figures; the measured numbers and the raw per-cell data are kept with the
session report (see "Where the numbers are"). Nothing under `fuzz/` was changed.

## Already built?

No. `origin/main` has no connection-reuse switch or variant in `fuzz/thirdparty`.

## What one input costs today

Every `Fuzz*` target in `fuzz/thirdparty/pgx` and `fuzz/thirdparty/mysql` does, per input:

- a new loopback listener (`hostile.NewServer`) and its accept goroutine;
- one goroutine per accepted connection, with a 4 s deadline;
- a new driver connection (`pgx.ConnectConfig`, or a new `sql.DB` for mysql);
- the oracle goroutine from `runWithOracles`, and the resource-guard probe wrapper;
- close of the client, then of the server.

There are no temp files per input except `FuzzMySQLLocalInfile`.

The pgx handlers also end each server step with `drainBriefly`, an idle read that
returns after a fixed 10 ms window. That wait is on the critical path of every pgx
query input. The mysql query and prepared targets read the client packet with exact
framing, so their critical path has no fixed wait; their 40 ms drain runs after the reply.

## Classification

| Target | New connection per input | Reusable | Reason |
|---|---|---|---|
| pgx Handshake | yes | no | the hostile handshake is the input |
| pgx SSLNegotiation | yes | no | the SSLRequest answer is the input |
| pgx SimpleQueryResponse | yes | yes | canned handshake, hostile reply to one Exec |
| pgx MessageLevel | yes | yes | generated reply to one Query |
| pgx CopyResponse | yes | with reconnect on error | Copy states leave the connection mid-stream |
| pgx ExtendedResponse | yes | no in practice | the statement cache changes the wire shape on reuse |
| pgx ResponseMixing | yes | partly | two statements on one connection by design |
| mysql Handshake | yes | no | the handshake is the input |
| mysql QueryResponse | yes | yes | exact packet read, no fixed wait |
| mysql PreparedResponse | yes | yes | prepare path |
| mysql MessageLevel | yes | yes | canary password derived per input |
| mysql ResponseMixing | yes | partly | two statements on one connection by design |
| mysql LocalInfile | yes | no | per-input temp file; the egress check needs the connection to end |

## Method

Three reusable targets were measured: pgx `SimpleQueryResponse`, pgx `MessageLevel`
and mysql `QueryResponse`. The variants were built in a scratch copy of the tree and
are not part of this change.

- Reuse: one loopback server and one client connection per fuzz worker process. The
  server keeps the shipped linger window after each reply (10 ms pgx, 40 ms mysql) and
  closes the connection if the client call has not finished by then, so a client stuck
  on an incomplete reply still ends by EOF as before. The client reconnects after any
  error that is not a server error response, or when the connection reports closed.
- Same oracles and the same resource-guard wrapper in every variant.
- pgx also ran a factorial, to separate connection reuse from the 10 ms idle drain:
  per-input or reuse, crossed with the shipped drain or an exact one-message read.
- Instrumented binaries (`go test -c -fuzz=...`), a fresh empty cache directory per cell
  (same seeds for every cell), `-parallel 2 -cpu 2`, 120 s per cell, three repeats per
  cell, alternating order, steady rate taken from the second half of the slice, machine
  load recorded before each cell. All 30 cells finished `PASS` with no failing input.
- Per-worker counters report inputs, sessions accepted, reused inputs, and inputs whose
  reply is a complete, well-formed response. The engine's own exec counter is bursty on
  slow targets, so both measures are kept.

## Findings

1. **Connection reuse alone does not change the rate.** On every target the reuse
   variant ran at about the same rate as the per-input one, within the repeat-to-repeat
   range. For pgx the reason is the idle drain: it sets a floor of about 10 ms per
   query input whether or not the connection is new.
2. **Most mutated replies cannot be reused anyway.** On pgx `SimpleQueryResponse` and
   mysql `QueryResponse` almost no fuzzer-generated reply is a complete, well-formed
   response, so nearly every input ends with the connection discarded and a reconnect.
   Only `MessageLevel`, whose replies come from a generator, is mostly reusable.
3. **The large gain comes from the idle drain, not the connection.** Replacing the
   fixed 10 ms drain with an exact one-message read raised the pgx rate several-fold,
   with the connection still opened per input. Combining it with reuse helped most on
   `MessageLevel`, where reuse actually applies.
4. **A persistent server sees pgx cancel connections.** When a call is cancelled
   mid-query, pgx dials a second connection with a CancelRequest. Per input the shipped
   harness closes its listener first, so that dial fails quietly; a persistent server
   accepts it. A reuse variant has to count and ignore those.
5. System-call time is a large share of the process tree's CPU on all variants and
   falls only modestly under reuse. `/usr/bin/time -l` was the only tool that gave
   it here (user and sys of the process tree); `sample`, `dtrace` and `fs_usage` were
   not usable in the sandbox, so there is no per-syscall breakdown.

## What the oracle loses by reuse

- **Poisoned connection.** A hostile reply can leave a connection in an input-dependent
  state, and the next input then runs against it. The reconnect-on-error rule removes
  most of this, but only for failures the client reports. Bugs that show up as a
  *successful* call on a desynchronised connection are exactly the class the per-input
  harness cannot miss and a reused one can mask.
- **Reproducibility.** An input no longer reproduces alone: it depends on the previous
  input on the same worker. Minimising a failing input, and replaying a corpus entry,
  stop being deterministic.
- **Per-input budgets.** The resource-guard probe no longer sees connection setup, so
  its allocation and CPU budgets measure a different thing.
- **Input-derived canary.** `MessageLevel` (pgx and mysql) derives the canary password
  from the input. With one connection per worker the password is fixed per worker, so
  the leak oracle checks a single value instead of one per input.
- **Targets where reuse is wrong by design:** see the classification table.

## Verdict

Not worth it as a reuse change: it does not reach the 2x bar on any measured target,
and it weakens the oracle. The idle drain is the cost to look at. A follow-up should
propose an exact-framing read for the pgx hostile handlers and check, target by
target, that the oracles see the same wire traffic. That is a separate change and is
not part of this measurement.

## Where the numbers are

The tables, per-cell data, variant sources and a `MANIFEST.sha256` (SHA-256) are in
the private session report `SESSION-CONNREUSE-1.md` and the session's `raw/` directory.
No fuzzer-found input bytes appear here or in the report; paths and hashes only.
