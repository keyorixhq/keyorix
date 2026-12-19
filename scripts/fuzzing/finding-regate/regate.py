#!/usr/bin/env python3
"""regate.py — finding re-fuzz gate.

Given a git diff range (or a list of changed files), maps the changed packages
to KFZ findings whose fuzz targets cover those packages, then:
  1. Replays any committed seed-corpus entries (testdata/fuzz/<FuncName>/<seed>)
     for each matched finding.
  2. Runs a bounded fuzz burst (default 60 s) for each matched target.

Exit codes (every non-zero code must fail the CI check):
  0  no finding touches the diff, a fork PR was skipped (said so), or every
     replay and burst passed
  1  a replay failed or a burst found a crash (the FINDING id is printed)
  2  configuration/registry error, missing seed, or an internal crash of this
     script (it never exits 0 on its own bug)
  3  incomplete: the wall-clock budget ran out or a step was killed at the cap;
     the unrun checks are listed and nothing is reported as passed

Usage:
  regate.py --diff-range HEAD~1..HEAD [options]
  regate.py --diff-names file1.go file2.go [options]
  git diff --name-only HEAD~1..HEAD | regate.py --stdin [options]

Registry (at least one):
  --registry DIR        Path to registry/findings/ directory (private fuzz-corpus).
                        May also be set via REGATE_REGISTRY env var.
  --public              Use only committed files: docs/security-closures.d rows
                        whose proving test is a Fuzz* func, plus gate.d opt-in/out
                        rows. Needs no secret. May be combined with --registry.

Optional:
  --targets-d DIR       Path to scripts/fuzzing/targets.d/ (default: auto-detect
                        relative to this script's location).
  --repo-root DIR       Repository root (default: auto-detect via git).
  --fuzztime DURATION   Fuzz burst duration (default: 60s); shortened so that all
                        bursts fit --budget, never below 10 s (then: exit 3).
  --budget SECONDS      Hard wall-clock cap for the whole run (default: 300,
                        0 = unlimited). A step still running at the cap is killed
                        with its process group.
  --gate-d DIR          Opt-in/opt-out rows (default: gate.d next to this script).
  --head-repo OWNER/R --base-repo OWNER/R
                        When they differ (fork PR) skip with a message, exit 0.
  --summary-file FILE   Also write a markdown result table (GITHUB_STEP_SUMMARY).
  --no-burst            Skip the burst step; run replay only.
  --no-replay           Skip the seed replay; run burst only.
  --id ID [ID...]       Only check these finding IDs.
  --dry-run             Print the matched findings table without running any tests.
  --registered-seeds FILE
                        JSON file mapping finding_id → [seed_rel_paths].
                        When provided, missing seed files are an error rather than
                        a silent gap.  Intended for the private-registry CI variant.
  -v, --verbose         Print full go test output on failure.
"""
import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def _auto_targets_d() -> str:
    """Find targets.d relative to this script's location."""
    candidate = os.path.join(_HERE, "..", "targets.d")
    candidate = os.path.normpath(candidate)
    if os.path.isdir(candidate):
        return candidate
    return ""


def _auto_repo_root() -> str:
    """Find the repository root via git."""
    import subprocess
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=True,
        )
        return r.stdout.strip()
    except Exception:
        return os.getcwd()


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Map a git diff to KFZ findings and run a re-fuzz gate.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--diff-range", metavar="A..B",
                        help="git diff range, e.g. HEAD~1..HEAD")
    source.add_argument("--diff-names", nargs="+", metavar="FILE",
                        help="explicit list of changed file paths")
    source.add_argument("--staged", action="store_true",
                        help="use git diff --cached (staged changes)")
    source.add_argument("--stdin", action="store_true",
                        help="read changed file names from stdin, one per line")

    p.add_argument("--registry", metavar="DIR",
                   help="path to registry/findings/ (or set REGATE_REGISTRY)")
    p.add_argument("--public", action="store_true",
                   help="registry from committed closures + gate.d (no secrets)")
    p.add_argument("--gate-d", metavar="DIR",
                   help="opt-in/opt-out rows (default: gate.d next to this script)")
    p.add_argument("--budget", type=float, default=300.0, metavar="SECONDS",
                   help="hard wall-clock cap (default: %(default)s, 0 = unlimited)")
    p.add_argument("--head-repo", metavar="OWNER/REPO",
                   help="PR head repository (fork PRs are skipped)")
    p.add_argument("--base-repo", metavar="OWNER/REPO",
                   help="PR base repository")
    p.add_argument("--summary-file", metavar="FILE",
                   help="write a markdown result table here")
    p.add_argument("--targets-d", metavar="DIR",
                   help="path to scripts/fuzzing/targets.d/")
    p.add_argument("--repo-root", metavar="DIR",
                   help="repository root (default: git rev-parse --show-toplevel)")
    p.add_argument("--fuzztime", default="60s",
                   help="fuzz burst duration (default: %(default)s)")
    p.add_argument("--no-burst", action="store_true",
                   help="skip burst step")
    p.add_argument("--no-replay", action="store_true",
                   help="skip seed replay step")
    p.add_argument("--id", nargs="+", metavar="KFZ-YYYY-NNN",
                   help="limit to specific finding IDs")
    p.add_argument("--dry-run", action="store_true",
                   help="print matched findings without running tests")
    p.add_argument("--registered-seeds", metavar="FILE",
                   help="JSON map {finding_id: [seed_path, ...]}. Without it, a "
                        "target with no committed seeds gets only the burst, "
                        "silently; with it, a missing seed is an error")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="print full go test output on failure")
    return p


def _get_diff_names(args, repo_root: str) -> list[str]:
    from regate_lib import git_diff_names, git_staged_names
    if args.diff_range:
        return git_diff_names(args.diff_range, repo_root)
    if args.staged:
        return git_staged_names(repo_root)
    if args.stdin:
        return [l.rstrip("\n") for l in sys.stdin if l.strip()]
    # args.diff_names
    return list(args.diff_names)


def _fmt_ok(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def _collapse_replays(rows):
    """One line per (finding, target) for passing replays: a func can have ~100 seeds."""
    from regate_lib import RunResult
    out, groups, counts = [], {}, {}
    for r in rows:
        if r.seed_name is not None and r.ok:
            key = (r.finding_id, r.target.pkg, r.target.func)
            if key not in groups:
                groups[key] = RunResult(r.finding_id, r.target, "", True, "", "")
                counts[key] = 0
                out.append(groups[key])
            counts[key] += 1
            groups[key].seed_name = f"replay: {counts[key]} seeds"
            continue
        out.append(r)
    return out


def _print_table(rows, verbose: bool = False) -> None:
    if not rows:
        return
    rows = _collapse_replays(rows)
    idw = max(20, max(len(r.finding_id) for r in rows))
    print(f"\n{'FINDING':<{idw}} {'TARGET PKG':<35} {'FUNC':<40} {'STEP':<30} {'RESULT'}")
    print("-" * (idw + 110))
    for r in rows:
        step = r.seed_name if r.seed_name else "(burst)"
        result = "UNCHECKED" if r.error_msg.endswith("(UNCHECKED)") else _fmt_ok(r.ok)
        if r.error_msg and not r.ok:
            result += f"  [{r.error_msg}]"
        print(f"{r.finding_id:<{idw}} {r.target.pkg:<35} {r.target.func:<40} {step:<30} {result}")
        if not r.ok and verbose and r.output:
            # Print only FAIL/panic lines to avoid leaking input bytes
            for line in r.output.splitlines():
                if any(line.startswith(p) for p in ("--- FAIL", "FAIL", "panic")):
                    print(f"    {line}")
    print()


_HELP_ANCHOR = "docs/fuzzing/finding-regate.md#when-the-gate-fails"


def _report_failures(rows, titles) -> None:
    """One line per failed check naming the FINDING it belongs to."""
    in_actions = os.environ.get("GITHUB_ACTIONS") == "true"
    for r in rows:
        step = f"replay {r.seed_name}" if r.seed_name else "burst"
        where = f"{r.target.pkg} {r.target.func}".strip()
        msg = (f"FINDING {r.finding_id} ({titles.get(r.finding_id, '')[:60]}): "
               f"{step} of {where}: {r.error_msg}. See {_HELP_ANCHOR}")
        print(f"FAILED: {msg}", file=sys.stderr)
        if in_actions:
            print(f"::error title=finding-regate {r.finding_id}::{msg}")


def _write_summary(path, rows, verdict) -> None:
    if not path:
        return
    lines = [f"### finding re-fuzz gate: {verdict}", "",
             "| FINDING | package | func | step | result |", "|---|---|---|---|---|"]
    for r in rows:
        step = r.seed_name or "burst"
        res = "UNCHECKED" if r.error_msg.endswith("(UNCHECKED)") else _fmt_ok(r.ok)
        if not r.ok and r.error_msg:
            res += f" ({r.error_msg})"
        lines.append(f"| {r.finding_id} | {r.target.pkg} | {r.target.func} | {step} | {res} |")
    with open(path, "a") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv=None) -> int:
    """Run the gate; any crash of this script exits 2, never 0."""
    try:
        return _main(argv)
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001 - fail closed on anything
        import traceback
        traceback.print_exc()
        print(f"GATE ERROR (internal, the gate did not run to completion): "
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def _main(argv=None) -> int:
    # Import here so tests can patch sys.path before import
    sys.path.insert(0, _HERE)
    from regate_lib import (
        BUDGET_MSG,
        TIMEOUT_MSG,
        Budget,
        GateConfig,
        ReproMissingError,
        RegistryError,
        UNCHECKED_MSG,
        changed_packages,
        load_gate_overrides,
        load_public_findings,
        make_runner,
        parse_duration,
        run_gate,
    )

    p = _build_parser()
    args = p.parse_args(argv)

    # An empty head repo with a base repo given is a deleted fork: skip, don't run it.
    if args.base_repo and args.head_repo != args.base_repo:
        print(f"SKIPPED: finding-regate does not run for fork PRs (head {args.head_repo or 'unknown'}, "
              f"base {args.base_repo}): it runs the PR's own code and fuzzes it. "
              "It runs in the merge queue before this PR can merge.")
        return 0

    registry = args.registry or os.environ.get("REGATE_REGISTRY", "")
    if not registry and not args.public:
        print("ERROR: --registry (or REGATE_REGISTRY) or --public is required.", file=sys.stderr)
        return 2

    targets_d = args.targets_d or _auto_targets_d()
    if not targets_d or not os.path.isdir(targets_d):
        print(f"ERROR: targets.d directory not found (tried {targets_d!r}).\n"
              "Pass --targets-d.", file=sys.stderr)
        return 2

    try:
        parse_duration(args.fuzztime)
    except ValueError as exc:
        print(f"ERROR: --fuzztime: {exc}", file=sys.stderr)
        return 2
    if args.budget < 0:
        print("ERROR: --budget must be >= 0", file=sys.stderr)
        return 2

    repo_root = args.repo_root or _auto_repo_root()
    gate_d = args.gate_d or os.path.join(_HERE, "gate.d")

    try:
        diff_names = _get_diff_names(args, repo_root)
    except Exception as exc:
        print(f"ERROR getting diff: {exc}", file=sys.stderr)
        return 2

    pkgs = changed_packages(diff_names)
    if not pkgs:
        print("no findings touch this diff")
        return 0

    registered_seeds = None
    if args.registered_seeds:
        try:
            with open(args.registered_seeds) as fh:
                registered_seeds = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR reading --registered-seeds: {exc}", file=sys.stderr)
            return 2

    budget = Budget(total_s=args.budget)
    try:
        extra = load_public_findings(repo_root, gate_d) if args.public else []
        opted_out, _ = load_gate_overrides(gate_d)
    except (RegistryError, OSError) as exc:
        print(f"ERROR (registry): {exc}", file=sys.stderr)
        return 2
    for fid, reason in sorted(opted_out.items()):
        print(f"NOTE: {fid} is opted out of the gate ({reason})", file=sys.stderr)

    cfg = GateConfig(
        registry_dir=registry,
        targets_d=targets_d,
        repo_root=repo_root,
        fuzztime=args.fuzztime,
        runner=make_runner(budget),
        no_burst=args.no_burst,
        no_replay=args.no_replay,
        only_ids=args.id or [],
        dry_run=args.dry_run,
        budget=budget,
        extra_findings=extra,
        opted_out=opted_out,
    )

    try:
        out = run_gate(diff_names, cfg, registered_seeds)
    except ReproMissingError as exc:
        print(f"ERROR (missing reproducer): {exc}", file=sys.stderr)
        return 2
    except RegistryError as exc:
        print(f"ERROR (registry): {exc}", file=sys.stderr)
        return 2

    if not out.matched_findings:
        print("no findings touch this diff")
        return 0

    titles = {fm.id: fm.title for fm in out.matched_findings}
    # Print matched findings summary
    print(f"\nFound {len(out.matched_findings)} finding(s) touching this diff:")
    for fm in out.matched_findings:
        funcs = sorted({t.func for t in fm.targets if t.func})
        pkgs_hit = sorted({t.pkg for t in fm.targets})
        print(f"  {fm.id}: {fm.title[:60]}")
        print(f"    packages: {', '.join(pkgs_hit)}")
        if funcs:
            print(f"    fuzz funcs: {', '.join(funcs)}")
    shared = {k: v for k, v in out.shared.items() if len(v) > 1}
    for (pkg, func), ids in sorted(shared.items()):
        print(f"  (one run of {func} in {pkg} covers {len(ids)} findings)")

    if args.dry_run:
        print("\n(dry-run: no tests executed)")
        return 0

    # Execute
    _print_table(out.rows, verbose=args.verbose)

    if not args.no_replay:
        for fm in out.matched_findings:
            for t in fm.targets:
                if t.func and not any(
                        r.finding_id == fm.id and r.target == t and r.seed_name
                        for r in out.rows):
                    print(f"NOTE: {fm.id} {t.pkg} {t.func}: no seed was replayed "
                          "(none committed or registered); burst only",
                          file=sys.stderr)

    failures = [r for r in out.rows if not r.ok]
    incomplete = [r for r in failures if r.error_msg in (BUDGET_MSG, TIMEOUT_MSG)]
    real = [r for r in failures if r not in incomplete]
    if real:
        _report_failures(failures, titles)
        print(f"GATE FAILED: {len(real)} check(s) failed"
              + (f", {len(incomplete)} not completed" if incomplete else "") + ".",
              file=sys.stderr)
        _write_summary(args.summary_file, out.rows, "FAILED")
        return 1
    if incomplete:
        _report_failures(incomplete, titles)
        print(f"GATE INCOMPLETE: {len(incomplete)} check(s) not run or killed within the "
              f"{args.budget:g}s budget; this is not a pass. Re-run the check, or split the PR.",
              file=sys.stderr)
        _write_summary(args.summary_file, out.rows, "INCOMPLETE")
        return 3

    unchecked = [r for r in out.rows if r.error_msg == UNCHECKED_MSG]
    # Runs, not rows: a func shared by several findings is run once.
    n_replay = len({(r.target.pkg, r.target.func, r.seed_name)
                    for r in out.rows if r.seed_name is not None})
    n_burst = len({(r.target.pkg, r.target.func) for r in out.rows
                   if r.seed_name is None and r.error_msg != UNCHECKED_MSG})
    for r in unchecked:
        print(f"UNCHECKED: {r.finding_id} {r.target.pkg} (no fuzz func, nothing run)",
              file=sys.stderr)
    if n_replay + n_burst == 0:
        # Never claim a pass when nothing ran.
        print(f"GATE UNCHECKED: 0 checks executed ({len(unchecked)} package-only "
              "target(s) not run; --no-burst/--no-replay or no seeds/funcs).",
              file=sys.stderr)
        _write_summary(args.summary_file, out.rows, "UNCHECKED (nothing ran)")
        return 0
    print(f"GATE PASSED: {n_replay} replay(s), {n_burst} burst(s), 0 failures"
          + (f", {len(unchecked)} UNCHECKED package-only target(s)." if unchecked else "."))
    _write_summary(args.summary_file, out.rows, "PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
