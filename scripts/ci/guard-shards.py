#!/usr/bin/env python3
"""Split the repo-wide guards (scripts/ci/run-guards.sh) across the repo-guards
legs, and prove afterwards that every guard ran exactly once (CI-REPOGUARDS-SPLIT-1).

run-guards.sh enumerates the guard units: one (module, package) pair per package
that holds a named or a source-scanning guard, plus one -run regex per module.
The split only affects BALANCE, never completeness: every unit lands in exactly
one shard whatever the weights say, and `check` proves it on every run.

  assign --shards N [--weights FILE]
      stdin: "<module>\t<package>" lines (run-guards.sh's enumeration).
      stdout: "<module>\t<package>\t<shard>\t<weight>" for every input line.
      Longest-processing-time packing: units sorted by weight (descending, then
      by key), each placed on the least loaded shard (lowest number on a tie).
      Deterministic for a given input and weights file, so every leg computes
      the same assignment from the same tree.

  check DIR
      DIR holds one plan file per leg (run-guards.sh --plan). Fails unless:
        - the legs declare the same shard count N and shards 1..N each once;
        - every leg computed the same full plan (units, shards, regexes);
        - every leg ran exactly the units the plan gives its shard, with the
          module's regex ("ran" lines are written from the very package list
          passed to go test, not from the plan);
        - so every unit ran in exactly one leg.
      A missing leg (cancelled before its upload, matrix entry removed without
      the shard count following) is a missing shard and fails.

  weights LOG...
      Prints a weights file from repo-guards job logs (`kgh run view --job <id>
      --log --full`): the "ok|FAIL <import path> <seconds>s" lines of go test.
      A package seen in several logs weighs its slowest time. Regenerate with
      every leg's log of one or two recent runs when a LEG-TIMEOUT-BUDGET
      warning names a repo-guards leg:
          python3 scripts/ci/guard-shards.py weights leg1.log leg2.log leg3.log \\
              > scripts/ci/guard-weights.tsv

Weights file rows: "<package dir relative to the repo root>\t<seconds>", and a
"*\t<seconds>" row for every package not listed (a new guard package is placed as
an average one until the file is regenerated). PACKAGE_OVERHEAD is added to every
unit: a package with a 0.3 s guard still costs its compile and link on the leg.
"""
import os
import re
import sys

MODULE = "github.com/keyorixhq/keyorix"
PACKAGE_OVERHEAD = 10.0  # seconds of compile+link per test binary, CI estimate
DEFAULT_WEIGHT = 5.0     # when the weights file has no "*" row


def die(msg):
    print(f"guard-shards: {msg}", file=sys.stderr)
    sys.exit(1)


def unit_key(module, pkg):
    """Repo-relative package dir: (".", "./server/http") -> "server/http",
    ("cli", "./cmd") -> "cli/cmd", (".", "./.") -> "."."""
    return os.path.normpath(os.path.join(module, pkg))


def load_weights(path):
    weights, default = {}, DEFAULT_WEIGHT
    if not path:
        return weights, default
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 2:
                die(f"{path}:{n}: want '<package>\\t<seconds>', got {line!r}")
            try:
                w = float(parts[1])
            except ValueError:
                die(f"{path}:{n}: weight {parts[1]!r} is not a number")
            if parts[0] == "*":
                default = w
            else:
                weights[parts[0]] = w
    return weights, default


def assign(shards, weights_path, lines):
    if shards < 1:
        die(f"--shards must be at least 1, got {shards}")
    weights, default = load_weights(weights_path)
    units = []
    seen = set()
    for line in lines:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 2:
            die(f"assign: want '<module>\\t<package>' on stdin, got {line!r}")
        if tuple(parts) in seen:
            die(f"assign: unit {parts[0]} {parts[1]} listed twice")
        seen.add(tuple(parts))
        w = weights.get(unit_key(*parts), default) + PACKAGE_OVERHEAD
        units.append((parts[0], parts[1], w))
    load = [0.0] * shards
    out = []
    for module, pkg, w in sorted(units, key=lambda u: (-u[2], unit_key(u[0], u[1]))):
        s = min(range(shards), key=lambda i: (load[i], i))
        load[s] += w
        out.append((module, pkg, s + 1, w))
    for module, pkg, s, w in sorted(out, key=lambda u: (u[0], u[1])):
        print(f"{module}\t{pkg}\t{s}\t{w:.1f}")
    for i, l in enumerate(load, 1):
        print(f"guard-shards: shard {i}/{shards} estimated {l:.0f} s", file=sys.stderr)


def read_plan(path):
    plan = {"shard": None, "rx": {}, "unit": {}, "ran": []}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            parts = line.rstrip("\n").split("\t")
            kind = parts[0]
            if kind == "shard" and len(parts) == 3:
                plan["shard"] = (int(parts[1]), int(parts[2]))
            elif kind == "rx" and len(parts) == 3:
                plan["rx"][parts[1]] = parts[2]
            elif kind == "unit" and len(parts) == 4:
                plan["unit"][(parts[1], parts[2])] = int(parts[3])
            elif kind == "ran" and len(parts) == 4:
                plan["ran"].append((parts[1], parts[2], parts[3]))
            else:
                die(f"{path}:{n}: unknown plan line {line.rstrip()!r}")
    if plan["shard"] is None:
        die(f"{path}: no 'shard' line")
    return plan


def check(directory):
    files = sorted(os.path.join(directory, f) for f in os.listdir(directory) if f.endswith(".tsv"))
    if not files:
        die(f"check: no plan files (*.tsv) in {directory}: no repo-guards leg uploaded its plan")
    errors = []
    plans = {}
    totals = set()
    for path in files:
        p = read_plan(path)
        i, n = p["shard"]
        totals.add(n)
        if i in plans:
            errors.append(f"shard {i} reported twice ({plans[i][0]} and {path})")
        plans[i] = (path, p)
    if len(totals) != 1:
        die(f"check: legs disagree on the shard count: {sorted(totals)}")
    n = totals.pop()
    missing = [i for i in range(1, n + 1) if i not in plans]
    extra = [i for i in plans if not 1 <= i <= n]
    if missing:
        errors.append(f"shard(s) {missing} of {n} reported no plan: their guards did not run")
    if extra:
        errors.append(f"shard(s) {extra} are outside 1..{n}")
    if not plans:
        die("check: no plans")
    ref_path, ref = plans[min(plans)]
    for i, (path, p) in sorted(plans.items()):
        if p["unit"] != ref["unit"] or p["rx"] != ref["rx"]:
            errors.append(f"{path} computed a different full plan than {ref_path} (tree or script differs between legs)")
    for unit, s in ref["unit"].items():
        if not 1 <= s <= n:
            errors.append(f"unit {unit[0]} {unit[1]} assigned to shard {s}, outside 1..{n}")
    ran_in = {}
    for i, (path, p) in sorted(plans.items()):
        for module, pkg, rx in p["ran"]:
            if rx != ref["rx"].get(module):
                errors.append(f"shard {i} ran {module} {pkg} with a regex other than the module's planned one")
            ran_in.setdefault((module, pkg), []).append(i)
    for unit, s in sorted(ref["unit"].items()):
        got = ran_in.get(unit, [])
        if len(got) == 0:
            if s in plans:
                errors.append(f"guard unit {unit[0]} {unit[1]} (shard {s}) never ran")
        elif len(got) > 1:
            errors.append(f"guard unit {unit[0]} {unit[1]} ran {len(got)} times (shards {got})")
        elif got[0] != s:
            errors.append(f"guard unit {unit[0]} {unit[1]} ran on shard {got[0]}, planned for shard {s}")
    for unit in sorted(set(ran_in) - set(ref["unit"])):
        errors.append(f"shard(s) {ran_in[unit]} ran {unit[0]} {unit[1]}, which is not in the plan")
    for i, (path, p) in sorted(plans.items()):
        print(f"guard-shards: shard {i}/{n}: {len(p['ran'])} package(s) ran ({os.path.basename(path)})")
    if errors:
        for e in errors:
            print(f"::error title=repo-guards completeness::{e}")
        die(f"check: {len(errors)} problem(s): the legs did not run every repo-wide guard exactly once")
    print(f"guard-shards: OK: {len(ref['unit'])} guard package(s) over {len(ref['rx'])} module(s), "
          f"each ran exactly once across {n} leg(s)")


LOG_RE = re.compile(r"\s(?:ok|FAIL)\s+(" + re.escape(MODULE) + r"(?:/\S+)?)\s+([0-9.]+)s(?:\s|$)")


def weights(logs):
    seen = {}
    for path in logs:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = LOG_RE.search(line)
                if not m:
                    continue
                key = m.group(1)[len(MODULE):].lstrip("/") or "."
                seen[key] = max(seen.get(key, 0.0), float(m.group(2)))
    if not seen:
        die("weights: no 'ok|FAIL <package> <seconds>s' lines in the logs")
    vals = sorted(seen.values())
    median = vals[len(vals) // 2]
    print("# Generated by scripts/ci/guard-shards.py weights; see that script's header.")
    print("# Format: <package dir>\\t<seconds of go test run time in a repo-guards leg>; `*` = every package not listed.")
    print(f"# Sources: {', '.join(os.path.basename(p) for p in logs)}")
    print(f"*\t{median:.1f}")
    for key in sorted(seen):
        if seen[key] >= 1.0:
            print(f"{key}\t{seen[key]:.1f}")


def main(argv):
    if len(argv) >= 1 and argv[0] == "assign":
        shards, wpath, rest = None, None, argv[1:]
        while rest:
            if rest[0] == "--shards" and len(rest) > 1:
                shards, rest = int(rest[1]), rest[2:]
            elif rest[0] == "--weights" and len(rest) > 1:
                wpath, rest = rest[1], rest[2:]
            else:
                die(f"assign: unknown argument {rest[0]!r}")
        if shards is None:
            die("assign: --shards N is required")
        assign(shards, wpath, sys.stdin)
    elif len(argv) == 2 and argv[0] == "check":
        check(argv[1])
    elif len(argv) >= 2 and argv[0] == "weights":
        weights(argv[1:])
    else:
        die("usage: guard-shards.py assign --shards N [--weights FILE] | check DIR | weights LOG...")


if __name__ == "__main__":
    main(sys.argv[1:])
