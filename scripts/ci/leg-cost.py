#!/usr/bin/env python3
"""Estimated cost of a test-suite leg from recorded per-package CI timings.

    python3 scripts/ci/leg-cost.py [--timings scripts/ci/root-leg-timings.tsv]
        [--leg root-4] [--procs 4] [--timeout 1800] [--move PKG ...] [--verbose]

Report only: prints, for the leg (its packages from scripts/ci-test-legs.sh,
pkgs_for_leg) and for the leg with the --move packages taken out plus a leg of
just those packages, the recorded seconds summed, the longest package, and the
wall estimate max(sum / procs, longest). Every package's `go test` binary has its
own -timeout (the matrix `timeout:` value), so the number that decides a timeout
is the longest single package, not the leg sum; the report flags any package over
half of --timeout. Packages of the leg that have no recorded timing are counted
and listed, never silently treated as free.

Timings file: `<package>\\t<seconds>` rows, `#` comments, from a CI run's
`ok <package> <N>s` lines. Exit 0 for a readable input, non-zero for an unreadable or empty
one (an empty estimate must not look like a small one).
"""
import argparse
import subprocess
import sys


def leg_packages(leg):
    script = 'source scripts/ci-test-legs.sh; pkgs_for_leg "$1"'
    out = subprocess.run(["bash", "-c", script, "_", leg], capture_output=True, text=True, check=True).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def read_timings(path):
    timings = {}
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            pkg, sep, sec = line.partition("\t")
            try:
                timings[pkg] = float(sec)
            except ValueError:
                raise SystemExit(f"leg-cost: {path}:{n}: want <package>\\t<seconds>, got {line!r}")
    if not timings:
        raise SystemExit(f"leg-cost: {path}: no timing rows")
    return timings


def estimate(pkgs, timings, procs):
    known = {p: timings[p] for p in pkgs if p in timings}
    missing = [p for p in pkgs if p not in timings]
    total = sum(known.values())
    longest = max(known.items(), key=lambda kv: kv[1], default=("-", 0.0))
    return {"packages": len(pkgs), "total": total, "longest": longest,
            "wall": max(total / procs, longest[1]), "missing": missing, "known": known}


def report(name, est, timeout, verbose=False):
    print(f"{name}: {est['packages']} packages, sum {est['total']:.0f}s, "
          f"longest {est['longest'][0]} {est['longest'][1]:.0f}s, estimated wall {est['wall']:.0f}s "
          f"(timeout {timeout}s), {len(est['missing'])} without a recorded timing (packages with no test files print no `ok` line)")
    for p, s in sorted(est["known"].items(), key=lambda kv: -kv[1]):
        if s > timeout / 2:
            print(f"  OVER HALF THE TIMEOUT: {p} {s:.0f}s")
    if verbose:
        for p in est["missing"]:
            print(f"  no timing: {p}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timings", default="scripts/ci/root-leg-timings.tsv")
    ap.add_argument("--leg", default="root-4")
    ap.add_argument("--procs", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--verbose", action="store_true", help="list the packages without a recorded timing")
    ap.add_argument("--move", nargs="*", default=[], help="package suffixes (e.g. internal/tamperbind) to put in a leg of their own")
    a = ap.parse_args()
    try:
        timings = read_timings(a.timings)
        pkgs = leg_packages(a.leg)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"leg-cost: {e}", file=sys.stderr)
        return 2
    if not pkgs:
        print(f"leg-cost: leg {a.leg} lists no packages", file=sys.stderr)
        return 2
    report(a.leg, estimate(pkgs, timings, a.procs), a.timeout, a.verbose)
    if a.move:
        moved = [p for p in pkgs if any(p.endswith("/" + m) or p == m for m in a.move)]
        rest = [p for p in pkgs if p not in moved]
        report(f"{a.leg} without {len(moved)} moved", estimate(rest, timings, a.procs), a.timeout, a.verbose)
        report(f"{a.leg}-heavy (moved)", estimate(moved, timings, a.procs), a.timeout, a.verbose)
    return 0


if __name__ == "__main__":
    sys.exit(main())
