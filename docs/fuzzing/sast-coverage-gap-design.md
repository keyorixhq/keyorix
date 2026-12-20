# Sink coverage gap: which sensitive code does no fuzz replay run?

`scripts/fuzz/sast-coverage-gap.sh` (with `tools/sinkinv`) lists call sites that
an inventory marks as sensitive and that no fuzz seed replay executes, ranked as
a backlog for new harnesses. It does not list new findings and it does not
judge whether a row is a defect. Output: `sast-coverage-gap.md` (top 30, one
line each on what a harness would need) and `sast-coverage-gap.tsv` (all rows).
Both are generated; this note is not.

## How a row gets its state

1. **Inventory** (`tools/sinkinv scan`): `go/parser` + `go/ast` over the root
   module's non-test Go files. A call is matched by import path and function
   name (aliases resolved through the file's imports). Classes: `exec`,
   `sql-built` (a `Sprintf` or `+` string with a literal passed to an
   Exec/Query method), `path` (non-constant file open, or a non-constant
   `filepath.Join` element), `archive` (zip, tar, decompress readers), `xml`,
   `yaml`, `json-decode`, `crypto-prim`, `crypto-compare` (`subtle` calls, or
   `bytes.Equal` with a secret-looking argument name), `reflect`, `unsafe`,
   `template` (Execute in a file that imports a template package), `redirect`
   (`http.Redirect`, a `Location` header write), `url-parse`, `url-outbound`
   (non-constant URL), `readall` (`io.ReadAll` not wrapped in a limit reader at
   the call).
2. **Reachability** (`reach` column): a name-based call graph. Starting from
   the exported functions of the entry packages (`server/http`, `server/grpc`,
   `server/middleware`, `internal/backupfmt`, `internal/config`), follow
   calls by name (package-qualified calls resolve to that package; method calls
   resolve to every method of that name in the module). It over-approximates.
3. **Coverage**: three Go text profiles, all taken with `-coverpkg` set to the
   packages that hold sink rows.
   - fuzz replay: `go test -run '^Fuzz'` on each root-module package with a
     fuzz target, seeds only (no mutation), 60 s cap per package;
   - unit: `go test -short -skip '^Fuzz'` for the packages that hold a sink or a
     fuzz target;
   - DAST (optional): `--dast-profile`, see `dast-coverage-recipe.md`.
4. **State**, first match wins: `fuzz-replay` (a replay block covering the
   line ran), `unit-only`, `reached-over-the-network` (only the DAST profile
   ran it), `neither`.
5. **Rank** (rows in a product file that fuzz replay did not run): class
   weight (exec 9, archive/sql-built 8, template/crypto-compare 7, path/xml/
   yaml/unsafe/redirect/url-outbound/readall 6, url-parse/crypto-prim 4,
   json-decode/reflect 3), +3 reachable from an entry function, +2 file changed
   in the last 90 days before HEAD, +2 package has no ADR conformance row, +1
   state `neither`, +20 reached over the network (a DAST profile was given).
   Ties keep scan order, so the output is deterministic for fixed profiles.

Without `--dast-profile` the output has no DAST column and is exactly what it
was before the option existed (`TestNoDASTOutputIsUnchangedByTheOption`).

## Relation to existing tools

- `scripts/fuzzing/sinkmap` already scans sink call sites by AST and ranks
  them by "not yet fuzzed" using a name match against harness sources. `sinkinv`
  reuses that idea but ranks by measured coverage instead of a name match,
  and covers the classes listed above.
- `tools/sast2fuzz` starts from a SARIF alert and emits a harness skeleton with
  a beacon; `autofuzzgen` and `reachgen` generate skeletons and rank
  third-party entry points. `sinkinv` generates nothing and reads no alerts: it
  answers "what do the harnesses we have not run", independent of any scanner.
- Code-scanning alert counts and scanner results were used only to calibrate
  the class list, and are deliberately not stored in this repository.

## Honest limits

- **Syntax only.** There is no `go/types`: no data flow, no constant
  propagation, no interface resolution. A sink fed only constants is listed, a
  sink reached through a helper that hides the call (a wrapper, a function
  value, a third-party function that itself opens a file) is not. A row means
  "a call of this shape exists here", never "this is unsafe".
- **Reachability is by name** and over-approximates (a method name shared by
  unrelated types links them) and under-approximates (calls through
  interfaces held in fields, function values, reflection, and anything not
  starting at the listed entry packages).
- **Replay coverage is not fuzzing coverage.** Seeds only run the corpus
  inputs, with no mutation; a line the replay ran may still never see a hostile
  input, and a line it did not run may be reached in minutes of real fuzzing.
  The state `fuzz-replay` therefore means "a harness drives this line", not
  "this line is well fuzzed". Coverage is line-block level, not path level.
- **Scope of the profiles.** Only the root module is covered: harnesses in
  nested modules (`cli`, `migrate`, `operator`, `fuzzkit`, `devtools`, ...)
  cannot be named from the root. `-coverpkg` is limited to packages that hold a
  sink row, and the unit profile comes only from the tests of sink-bearing or
  fuzz packages, so a sink exercised only by another package's unit tests shows
  as `neither` or `fuzz-replay` only. A package whose run fails or times out
  contributes whatever profile it wrote (a run that hits its time cap keeps the
  counts gathered so far, so its coverage is understated); the script logs each
  such run in `actions.log` and prints their count. Large packages (`internal/core`,
  `internal/storage`, `server`) did not finish their unit run inside the cap on the
  reference run, so their rows are more likely labelled `neither` than the
  truth. Fuzz replay is capped at 60 s per package, as the harness policy
  requires.
- **Generated files** (`// Code generated ... DO NOT EDIT.`) stay in the call
  graph but contribute no rows; `tools/sinkinv` does not list itself.
- **Classes are a list, not a proof of completeness.** Network dialers,
  token and session logic, and authorization checks have no sink shape and do
  not appear unless they contain one of the calls above.
- **The recency and ADR terms** use git history relative to HEAD and the
  `docs/adr-conformance-enforced*` ledger; a squash merge makes "changed
  recently" coarse.
- **The DAST column** has only been exercised on a synthetic server on a
  laptop; no measurement exists for the DAST stack.

## Harness backlog

The rows of `sast-coverage-gap.md` are a list, not harnesses; none were
written here. A harness for a row needs the input generator and oracle named in
its last column.

## Re-running

```sh
scripts/fuzz/sast-coverage-gap.sh                 # full run, a long one: replays then unit tests
scripts/fuzz/sast-coverage-gap.sh --reuse         # re-join previous profiles
scripts/fuzz/sast-coverage-gap.sh --dast-profile DIR_OR_FILE
go test ./tools/sinkinv/                          # inventory and join tests
```
