# sast-emit: from the sink list to draft fuzz targets

`tools/sastemit` turns the sink inventory (`tools/sinkinv`, see
`sast-coverage-gap-design.md`) into a short, ranked list of **tuples** and, per
tuple, a **draft** fuzz test. It is a lead generator. It writes no target, edits
no `targets.d/` file and no `targets.conf`, and nothing it emits compiles unless
someone asks for it. A person reads each draft, builds the fixture, writes the
oracle, shows that the oracle goes red on a planted defect, and only then adds
the file to the tree as a real target (the triage loop below).

It does not read alerts (that is `tools/sast2fuzz`, which starts from a SARIF
file and a single beacon per alert) and it does not rank existing targets (that
is the sink-guided ranking on the rigs). It answers one question: for the sinks
that no harness drives, where should a sound oracle be pointed first, and what
shape should that oracle have.

## Tuple format

One tab-separated row per candidate (`sastemit extract`), sorted by `score`
descending, then file and line:

| column | meaning |
|---|---|
| `id` | `se` + 8 hex digits of a hash of file, function, class and the ordinal of the sink inside that function. It does not change when lines move. |
| `kind` | the template: `parser`, `alloc`, `authz`, `crypto`, `format`, `sink` |
| `class` | the sink class that produced the row: a `sinkinv` class, or one of the three the extractor adds itself (`alloc-mul`, `authz-name`, `csv`) |
| `func` | the enclosing function as `sinkinv` prints it, `Name` or `(Type).Name` |
| `file`, `line` | module-relative path and the line of the sink call |
| `reach` | `yes` when the name-based call graph from an entry package reaches the function (`sinkinv`'s `reach` column), else `no` |
| `harness` | `no`, `yes:name` (a `Fuzz*` function in the same package, or one that names the function through the package, mentions it) or `yes:replay` (the coverage-gap table does not list the row, so a fuzz replay ran it) |
| `gated` | `yes` when a key-gated wall precedes the sink in the same function (see below), else `no` |
| `severity`, `score` | class weight, and `severity` times 3 when `reach` is `yes` |
| `detail` | what matched, copied from the inventory |

The default output keeps only rows with `reach=yes`, `harness=no`, `gated=no`.
`-all` keeps every row so the filter itself can be audited; each row dropped by
the default filter is counted on stderr by reason.

### Kinds

| kind | sink classes | oracle family |
|---|---|---|
| `parser` | `archive`, `xml`, `yaml`, `json-decode`, `url-parse` | never panic, bounded work |
| `alloc` | `readall`, `alloc-mul` (a `make` whose length is a product) | bounded work (CPU and allocation against input size) |
| `authz` | `authz-name` (a function whose name says it decides access) | fail-closed differential against a deny-by-default stub |
| `crypto` | `crypto-prim`, `crypto-compare` | round trip and tamper rejection; compare agrees with a reference |
| `format` | `template`, `redirect`, `csv` | injection: control characters, spreadsheet formula prefix, forged log or header line |
| `sink` | `path`, `exec`, `url-outbound`, `sql-built` | the shared taint oracle (`internal/fuzzutil/taint`) |

`reflect` and `unsafe` rows have no template. They are listed under
"skipped: no-template" and never silently dropped.

### What the extractor does not know

- **Wall.** `gated=yes` means: in the same function, a call whose name looks
  like a signature, token or MAC check (`Verify*`, `Validate*Signature`,
  `CheckSignature`, `ParseWithClaims`, `Authenticate*`, `hmac.Equal`) appears on
  an earlier line than the sink. Crypto rows are never marked gated (the sink is
  the check). A wall in a caller is not seen.
- **Existing harness.** A name match, not coverage. A method counts only when its
  receiver type is mentioned too. A harness that reaches the function through a
  wrapper the test does not name is not seen, and a harness that names the
  function but never feeds it hostile input counts as covering it. The
  coverage-gap table, when given with `-gap`, is the measured side.
- **Reach.** Inherits every limit listed in `sast-coverage-gap-design.md`.
- **Alloc and authz are name and shape rules**, not data flow. `alloc-mul` fires on
  `make(T, a*b)` with a non-constant product; `authz-name` on an exported function
  returning `bool` or `error` whose name starts with `Authorize`, `Allow`,
  `CanAccess`, `Can`, `CheckPermission`, `CheckAccess`, `Has*Permission` or
  `Has*Role`.

CodeQL is not used. It is installed on the development Mac and
`codeql resolve languages` works offline, but no Go query pack is present
(`codeql resolve qlpacks` lists only the upgrade pack), so a Go database would
need the network. The extractor is go/parser based and deterministic; a
CodeQL-derived list can be fed in later as another input in the same tuple
format.

## Templates

Every draft starts with the build constraint `//go:build sastemitdraft` and the
marker line

```
// DRAFT generated by sast-emit: refine the oracle by hand
```

followed by the tuple (`//sastemit:tuple id=... kind=... class=... file=... line=...`),
the entry the draft calls, and `TODO(fixture)` / `TODO(oracle)` comments. The fuzz
function is named `FuzzSastEmit<Kind>_<id>` and begins with a `f.Skip` that names
the refinement still owed, so a draft that is built by mistake does nothing.
Seeds are generic hostile shapes for the kind; no seed is taken from an alert,
a finding or a registry record.

- **parser** (`fuzzutil.Guard` + `boundedwork.Check`). The input is `[]byte`. The call runs under
  the hang and panic guard, then again with the input scaled up (`ScaleRepeat`);
  the check fails when the work grows faster than the input. Refinement: the
  scaler must grow the dimension that can blow up (depth, aliases, entry count),
  and the call must go through the same size cap the production caller applies.
  Not proven: that the output is right, only that it returns in bounded time.
- **alloc** (`boundedwork.Check`, memory arm preferred). Same call shape. The seeds
  are repeated and nested bytes. Refinement: a product of two attacker-chosen
  numbers needs both numbers in the fuzz signature, not one scaled byte string.
- **authz** (differential). A local `outcome` classifier maps the result to
  `allowed`, `denied` or `other` with the mapping of `server/authzdiff`'s
  `coreOutcome` (typed refusal means denied, `nil` means allowed, any other error
  is `other`). The draft drives the function as a principal that must be refused
  and fails when the outcome is not `denied`: `allowed` is a fail-open, `other` is
  an untyped error where a typed refusal is owed. Refinement: build the world with
  a granted and an ungranted principal (the parity harnesses' fixtures), and in
  `server/authzdiff` use its own `coreOutcome` instead of the local copy. Not
  proven: that a granted principal is allowed; the refinement adds that positive
  control.
- **crypto**. For `crypto-prim`: round trip of a fixed test key, then a single bit
  flipped in ciphertext, tag or associated data must be rejected. For
  `crypto-compare`: the target must agree with `subtle.ConstantTimeCompare` on
  equal inputs and on inputs that differ at one chosen byte. The key is generated
  inside the draft, never read from a file. Timing is not measured here
  (`internal/fuzzutil/timingct` does that).
- **format**. Output is captured and checked three ways: a control character
  (CR, LF, ESC, NUL) from the input must not appear raw; a cell that starts with
  `=`, `+`, `-` or `@` must be neutralised; a line forged by embedding a newline
  and a log or header prefix must not appear as its own line. The check helper is
  a TODO the reviewer tightens to the real grammar of the output.
- **sink** (shared sink oracle). The input is wrapped with `taint.Str` or
  `taint.PathStr`; `taint.RequireOverlay` fails the run when the overlay is off, so a
  draft cannot pass with the oracle silent; `taint.Check` fails on a marker that
  reaches a sink class the draft did not allow. `taint.Allow` rows are a TODO that
  names the legitimate flows (a config field that names a file); each needs a
  reason. Class mapping: `path` to path, `exec` to command, `url-outbound` to host,
  `sql-built` to query. Run it as the existing taint harnesses do
  (`-tags taintoverlay,sastemitdraft -overlay ...`).

## Output rules (enforced in code, `go test ./tools/sastemit/`)

- `-out` must contain a directory the go tool skips for `./...` (a name starting
  with `.` or `_`); default `.scratch/sast-emit`. Anything else is refused.
- A path under `scripts/fuzzing/` is refused, and the emitter has no code that
  writes `targets.d/` or `targets.conf`.
- An existing file is overwritten only if it is itself a draft (carries the marker).
- `MANIFEST.tsv` next to the drafts lists tuple, file and fuzz name, with the status
  `emitted` or `skipped:<reason>`.

## Triage loop (the human gate)

1. `go run ./tools/sinkinv scan > scan.tsv`, then `sastemit extract` (with `-gap
   docs/fuzzing/sast-coverage-gap.tsv` when that table is current).
2. Take the top rows by `score`. `sastemit emit -top 5` writes drafts under `.scratch/`.
3. For each draft: build the fixture; write the oracle; add a positive control (an
   input the target must accept, so a vacuous pass cannot hide); add seeds; add a
   plant entry under `scripts/fuzzing/oracle-health/entries.d/` (the smallest change to
   the code under test that breaks the invariant) and see it go red with the marker
   and green on the control; then move the file into the package, drop the draft
   marker and the build tag, and add `scripts/fuzzing/targets.d/` by the usual
   steps.
4. A draft whose oracle cannot be made sound is dropped, and the reason goes in
   the private report. A row for which no sound oracle exists stays in the list.

## Recall check

To test that the extractor would have listed a function that later needed a fix:
export the fix's parent (`git archive <parent>` into a scratch directory), run
`sinkinv scan --root` and `sastemit extract -all` there, and look for the
function. The results are kept in the session report, not here.

## Running

```sh
go run ./tools/sinkinv scan --root . > .scratch/scan.tsv
go run ./tools/sastemit/cmd/sastemit extract -root . -scan .scratch/scan.tsv \
    -gap docs/fuzzing/sast-coverage-gap.tsv -top 20 > .scratch/tuples.tsv
go run ./tools/sastemit/cmd/sastemit emit -root . -tuples .scratch/tuples.tsv -top 5
go vet -tags sastemitdraft ./internal/foo   # only after copying a draft next to its package
go test ./tools/sastemit/
```
