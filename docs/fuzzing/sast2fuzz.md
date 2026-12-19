# sast2fuzz: from a static-analysis alert to an annotated dynamic verdict

`tools/sast2fuzz` closes the loop *static alert -> in-wall harness skeleton with a
"sink reached" beacon -> dynamic annotation*. Usage is in
[`tools/sast2fuzz/README.md`](../../tools/sast2fuzz/README.md); this note records
why it exists, what it replaces, how it decides, and what it does not do.

## 1. Inventory: the #1925 tooling and why it never ran end to end

| Piece | Where | What it does |
|---|---|---|
| `FuzzHarnessTargets.ql` | `.github/codeql/manual-queries/` | Taint query; rows are `FUZZ-TARGET kind=<parser\|authz\|crypto\|format> fn=...`. Moved out of the CI-scanned pack by #1932 because it flooded code scanning with leads. Runs only by hand. |
| `autofuzzgen` | `scripts/fuzzing/autofuzzgen/` | `//go:build ignore` emitter: `-tuples` (query rows -> one skeleton per lead) or `-root` (every fuzzable exported func -> `FuzzAuto_<name>`). |
| `sinkmap` | `scripts/fuzzing/sinkmap/` | AST scan of own sink call sites, ranked by "not yet fuzzed". |
| `reachgen` | `scripts/fuzzing/reachgen/` | Ranks third-party entry points called from Keyorix code. |
| `harness-acceptance.sh` | `scripts/fuzzing/` | Manual gate for a promoted harness. |

B2/M10 meant to run the query, emit skeletons, review them, and promote the
ones that hold. The one recorded run (M10, 2026-09-27, merged with the reviewed
fuzzers in #2214) went from 268 query rows to 199 leads to 168 skeletons, and
2 harnesses were promoted. It never ran again, for structural reasons rather
than lack of time:

1. **No input contract with the scanners that actually run.** autofuzzgen reads
   the JSON of one manual query, not the SARIF that CodeQL, gosec and Semgrep
   already produce, so every run needed a manual CodeQL invocation first.
2. **No beacon.** A skeleton could not say whether fuzzing reached the sink, so
   "the fuzzer ran clean" and "the fuzzer never got there" looked the same.
3. **No annotation step.** Nothing read fuzz results back onto the alert;
   triage was a person comparing logs with a CSV.
4. **One skeleton per lead.** 168 skeletons for one run, most of them behind the
   same few entry points, is more review than anyone schedules.

## 2. Design

**Input.** SARIF 2.1.0 from CodeQL, gosec or Semgrep (any number of files), or
SARIF-free `file:line:kind` sink specs. The sink kind comes from, in order:
an explicit rule table, the rule's CWE (gosec relationships, CodeQL
`external/cwe/cwe-NNN` tags, Semgrep `CWE-NNN:` tags), then rule-id keywords.
Kinds are `path`, `sql`, `command`, `ssrf`, `deserialization` and `crypto`.
Anything else, plus generated, vendor, testdata and `_test.go` locations, is
recorded as skipped with a reason. Nothing is dropped silently.

**Identity.** Alert ID = first 12 hex characters of
`sha256(kind \0 file \0 line)`. The same sink reported by two tools is one
alert. IDs, file names and output order are stable, so a rerun on an unchanged
tree is byte-identical (tested on two different temp roots).

**Skeleton.** One template per kind, written as
`<pkg>/sast2fuzz_<kind>_<id>_test.go` in the sink's package (in-wall: unexported
code is in reach). Each skeleton contains:

- `f.Skip(...)` as its first statement. It is inert until a person reviews it.
- A call stub to the enclosing function, with `TODO(fixture)` where an argument
  or a method receiver needs real construction (status `:fixture-needed`).
- A beacon comment `//sast2fuzz:beacon id=<id> file=<f> line=<n>`. The beacon is
  a `-coverpkg` line check, not a code hook: nothing is injected into product code.
- `TODO(oracle)` markers. An oracle that fires logs `sast2fuzz-oracle alert=<id>`.

**Annotation.** `classify` reads the manifest, one or more coverage profiles
(`go test -coverpkg=<pkg> -coverprofile=...`) and fuzz logs, and gives each alert
one verdict:

| Verdict | Condition |
|---|---|
| `validated` | the sink line is covered (count > 0) **and** its oracle marker fired |
| `reached-clean` | the sink line is covered, and no attributed oracle failure exists |
| `not-reached` | the line is instrumented with count 0, or not instrumented (evidence says which `-coverpkg` to add) |
| `out-of-scope` | skipped at emit time |

A marker without coverage is reported as inconsistent and never counts as
validated. A failing harness without a marker is reported in the evidence, not
attributed to the alert.

**Chokepoint clustering.** `cluster` loads the module with `go/packages`, builds
a VTA call graph (refined from CHA; `-algo cha` for the coarse one) and computes
dominators (Cooper-Harvey-Kennedy) over a virtual root that has an edge to every
entry point: every function with no callers in the loaded graph, plus
`main`/`init`. Each alert is assigned to its deepest dominator that dominates at
least `-min` (default 2) alerts. Each cluster gets one harness carrying all of
its beacons, and every alert keeps its own beacon and oracle marker. A function
that dominates a sink lies on *every* loaded path to it, so fuzzing the
dominator cannot miss a path that fuzzing the sink's own function would catch.

A caller-less method-set wrapper of an **unexported** method is not an entry
point. ssa builds it for the pointer method set, but only same-package interface
dispatch can call it (CHA already holds those edges), and reflection cannot call
unexported methods. Treating it as an entry faked a bypass and split the
`netutil` cluster below. Thunks and bound-method wrappers can escape as values,
so they stay entries.

## 3. What it does not do, and where it can be wrong

- Generated harnesses are **untrusted and never executed** by the tool or its
  tests. Tests check them compile-only (`go vet`, via `-overlay` for the real
  tree). Running them is a reviewed, deliberate fuzz campaign.
- Dominance is over the **loaded** packages only. A callback invoked from a
  dependency (an HTTP mux, a gRPC server) shows as a caller-less entry, which is
  conservative: it can only make clusters smaller.
- Closures and dynamic calls are resolved only as far as VTA resolves them.
  An unresolved edge can hide a bypass and make a cluster too large. The
  `-explain` chains show the path for review.
- Line-granular coverage marks a line hit when any block containing it ran.
  For a multi-statement line this over-reports `reached-clean`.
- Load or type errors abort clustering (`refusing`), because missing packages
  would hide call edges.
- A "deserialization" kind is reported only for decode-of-attacker-bytes rules.
  Resource-exhaustion rules (CodeQL `keyorix-unbounded-decoder-read`) are left
  unmapped on purpose.

## 4. Checks on real code (SARIF-free sinks and the CodeQL run on main)

- **AuthorizePrincipal** (`internal/core/authz.go`): the two sinks inside it
  cluster at `AuthorizePrincipal`. The scoped-permission sink in
  `userHasScopedPermission` does **not**, because `Authorize` and
  `principalHasScopedPermission` call it directly. That is a real second entry,
  not a tool artefact.
- **netutil Disallow** (`internal/netutil/dialer.go`): the three checks cluster
  at `(Dialer).resolveValidated`. Before the wrapper rule, the `(*Dialer).disallow`
  wrapper split them. `notifychan`'s `isDisallowedIP` stays a singleton.
- **/system proxy**: not applicable. The layer was removed by ADR-108 (see the
  note at the top of `docs/adr-088-system-proxy-layer-design.md`).
- **CodeQL SARIF from main**: 8 alerts. Two resource-exhaustion alerts are
  out of scope; the other 6 alerts give 4 harnesses, because the three
  `scripts/metrics/surfacewalk` SSRF sinks share the chokepoint `probe`. All
  skeletons pass `go vet` through an overlay.

## 5. CI wiring (proposal, not active)

`.github/**` is untouched. The proposed workflow is
[`sast2fuzz.workflow.yml.proposed`](sast2fuzz.workflow.yml.proposed). It
runs after the CodeQL workflow on `main`, downloads that analysis's SARIF
through the code-scanning API, adds a gosec SARIF, runs `emit` and `cluster`,
and uploads the skeletons and the manifest as an artifact. It never compiles
them into a product build and never runs them.

keyorix is a public repository, so the CodeQL analysis it already runs is free,
and its SARIF is the first real input. A private repository (corobix-private)
needs GitHub Advanced Security for CodeQL. That is a cost decision for the
owner; gosec and Semgrep SARIF work there for free.
