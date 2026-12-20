# Stream, error-log and reach oracles

Three small helpers under `internal/fuzzutil/` that existing harnesses call.
They add checks to inputs the harnesses already generate; none changes product
code or product logging.

| Helper | Question it answers |
|---|---|
| `streamcheck` | Does a reader or writer based function behave the same however its bytes arrive, and does it report a failing stream? |
| `errlogcheck` | Did an input that must be a client error leave an ERROR-level log record? |
| `reachcheck` | Did the run reach the states each harness says its assertions depend on? |

## streamcheck

`streamcheck.CheckChunkInvariance`, `CheckMidStreamError` and `CheckShortWrite`
take a `Parser` (`func(io.Reader) (fingerprint string, err error)`) or a
`Producer` (`func(io.Writer) error`) and the sample bytes.

1. **Chunk invariance.** The parse of the whole buffer is compared with the
   parse of the same bytes delivered one byte at a time, in halves, with a data
   error alongside the last byte (`iotest.DataErrReader`) and in seeded random
   chunk sizes. Fingerprint and success/failure must agree.
2. **Mid-stream error.** The reader fails after N bytes (0, 1, half, last byte
   and extra offsets, plus `iotest.TimeoutReader`). The function must return an
   error or a result no different from the whole parse; it must not panic. A
   success on a stream that failed before the end is reported when the whole
   parse failed, or always with `Options.Strict`.
3. **Short and failing writers.** The producer runs against a writer that fails
   after N bytes and one that accepts fewer bytes than offered and returns
   `io.ErrShortWrite`. The producer must return an error. A writer that
   silently accepts fewer bytes without an error is only used with
   `Options.Silent`, because `compress/flate` ignores short write counts and no
   gzip based producer can pass it.

Wrappers (`NewErrAfterReader`, `NewRandomChunkReader`, `NewShortWriter`,
`NewFailAfterWriter`) are exported for harnesses that need one case.

**Wiring.** A harness adds one `_test.go` file next to its package (or a call in
its fuzz body) that builds a `Parser` from the function under test and calls the
three checks on a valid sample and a few damaged ones. Use `Strict` when the
format has a trailer that the parser must read to the end (checksum, gzip
footer, tar end marker).

Wired on: `pkg/bundleverify` (`Verify`, `WriteBundle`),
`internal/releaseverify` (`ParseChecksums`, also in its fuzz body),
`internal/mcp` (`Server.Serve` read and write side),
`internal/backupfmt` (`ExtractArchive`, `WriteBackup`).

## errlogcheck

`errlogcheck.RecordErrors(t)` installs a recorder as the slog default and as the
standard logger's output for the test. Standard-log lines are classified by the
level `internal/logging` itself infers, so the oracle follows the product's own
idea of an ERROR line. Flags and writer are restored when the test ends.

```go
rec := errlogcheck.RecordErrors(t)
mark := rec.Mark()
// ... send the input ...
errlogcheck.RequireStatus(t, errlogcheck.Default(), "my-harness", rec, mark, status, "malformed body")
```

`RequireStatus` checks only when `status` is 4xx. A table test that knows the
expected class passes the expected status, which also catches an input that
should be refused as a client error but is answered with an internal-failure
response. `Require` skips the status test for harnesses that call a decoder and
see only an error.

A harness must call it only for inputs that are client errors by construction.
An input that can reach a failing backend (for example a well-formed request
whose backend is stubbed to fail) is not in that class.

**Allowlist.** `internal/fuzzutil/errlogcheck/allowlist.d/` holds one `<name>.tsv`
file per exception, each with one row `harness<TAB>message substring<TAB>reason`.
A row without a reason is refused at load. A reason says why this path may log
at ERROR for a client error. Delete the file when the cause is fixed. The
directory has no exceptions today.

Wired on: `internal/mcp` (`FuzzMCPServe`), `server/http/handlers`
(`FuzzSCIMUserWriteStateChange`, `FuzzJSONDecodeBoundedWork`, the share,
restore and render refusal tables), `server/http/handlers/httpx`
(`FuzzHTTPXDecodeEdge`).

## reachcheck

A harness calls `reachcheck.Declare(harness, states...)` once it knows it runs
(after its own skips) and `reachcheck.Reached(state)` at the point each state
is entered. The package's `TestMain` runs the tests through
`os.Exit(reachcheck.Run(m.Run))`. A plain `go test` run prints
`reachcheck: harness=<h> state=<s> count=<n>` for every declared state and
fails when one is zero. Under `-fuzz` the counts are printed and the run is not
failed (workers are separate processes). A run with a subtest filter in `-run`
(`-run 'FuzzX/<entry>'`, the replay of one corpus entry) or with `-skip`
reaches only what the selected inputs reach: it also prints the counts and
does not fail.

An unreached declared state is the finding: either the seed corpus lacks an
input for it or the harness cannot reach it. Do not weaken the declaration.
`reachcheck.KnownOpen(harness, state, reason)` keeps the run green for a state
that is known not to be reached, with the reason in the output. It fails the
run once the state is reached, so the entry is removed with the fix.

Wired on: `server/http` (`revoke-oracle`, `api-sequence`,
`multitenant-isolation`, `concurrent-linearizable`) and `server/faultops`
(`storage-fault-operations`, `mixed-principal-authority`).

## Checks for the helpers themselves

Each helper has unit tests with planted violations (a parser whose result
depends on chunking, a swallowed read error, a producer that ignores a failing
writer, an ERROR record after a refusal, a harness that declares an unreachable
state), so a helper that stopped detecting would fail its own tests.
