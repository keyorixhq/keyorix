# Day-1 fuzzing checklist for a new Go project

This is one page, based on the playbook in gap-analysis §4 and on what held up in Keyorix.
Each step names the kit piece it uses (see the [inventory](README.md)). Work through it in
order: each step relies on the one before it.

## Before the first harness

- [ ] **Threat-model the entry points.** List every place untrusted bytes enter: HTTP and
  gRPC bodies, files, env, CLI args, peer responses and stored rows read back. Give each one
  a trust boundary, an attacker and an impact class. These become the target-registry
  fields (`trust_boundary`, `attacker`, `impact_class`). Start with the rows the
  gap analysis proposes even before the tooling reads them.
- [ ] **Pick oracles by sink, not by input.** For each entry point, name the sink it can
  reach, then the oracle that catches misuse of that sink:

  | Sink kind | Oracle (stdkit package) |
  |---|---|
  | anything | `fuzzutil.Guard`: panic and hang budget (always on) |
  | parser, decoder, recursion | `boundedwork`, `complexity`: work grows with input size |
  | logs, errors, responses | `canary`: plant a canary secret, scan every output |
  | SQL, exec, path, template | `sinkspec` + `taint`: tainted value reaches a sink unescaped |
  | two implementations of one spec | `fuzzkit/diffkit`: differential runner with verdict classes |
  | encode/decode pairs | fixed point: `decode(encode(x)) == x`, `f(f(x)) == f(x)` |
  | concurrency | `schedfuzz`: seeded scheduler, plus a linearizability check |

- [ ] **Copy the kit.** Take `fuzzkit/stdkit` as a module (its only dependency is
  `golang.org/x/sys`). Do not take it before the licence decision (LICENSE-1) is
  recorded: every file still carries a placeholder SPDX header.

## The first harnesses

- [ ] **Write in-wall fixtures.** Harnesses call the real code in-process with real
  (test) keys and stores, so nothing leaves the process. Every harness gets seeds in
  `testdata/fuzz/<FuzzName>/`, and a plain `go test` replays them on every PR.
- [ ] **Register every target.** Add one `targets.d/<pkg>__<FuzzName>.conf` row
  (`<pkg>|<FuzzName>|<fuzztime>`) plus a budget priority. A generator writes the merged
  file, and CI fails when the merged file or the set of real `Fuzz*` functions drifts.
- [ ] **Add a dictionary where the input has magic values.** `dictgen ./pkg` collects the
  comparison literals, and `dict.Wrap` feeds them to an unchanged harness body
  ([dict.md](dict.md)).
- [ ] **Red-proof every oracle.** Break the code under test on purpose (or feed a
  known-bad seed) and watch the harness fail. Commit the failing seed as a regression
  seed. An oracle nobody has seen fail is not an oracle.
- [ ] **Gate new harnesses on reach.** The seed corpus must reach the target function,
  and coverage must clear a floor (the `harness-acceptance.sh` idea). A harness that
  never reaches its sink is worse than none, because it looks like coverage.

## CI tiers (set up in this order)

1. **Seed replay on every PR.** Plain `go test` runs the committed seeds. It costs nothing
   extra and catches regressions.
2. **Fuzz-changed on every PR.** Fuzz only the targets the diff affects, about 90 s each
   (the `fuzzplan` idea).
3. **Nightly rig.** Run every target for its budget with corpus persistence, harvest
   crashers and run a dead-man check that alerts when the rig stops reporting.
4. **Burst on demand.** Run long campaigns for a release or a new attack surface.

ClusterFuzzLite can supply tiers 2 and 3 for a public repository. See
[clusterfuzzlite.md](clusterfuzzlite.md) for when it pays off.

## Keeping it honest

- [ ] **Run diff-scoped mutation on oracle code.** A surviving mutant in an oracle means
  that oracle passes broken code.
- [ ] **Keep a ledger and a FINDING doc for every confirmed bug.** Record the bug, the
  regression test that names it and the fixing commit, and verify the fix by running the
  test, not by citing the commit.
- [ ] **Follow the disclosure rules.** Crashers live in a private corpus repository. A
  defect in a third-party library is reported privately to its maintainers, never in a
  public issue, PR or CI log of ours.
- [ ] **Keep the rig's output out of public CI.** A public fuzz job must not upload
  crash inputs as public artifacts for targets that exercise unfixed third-party code.
