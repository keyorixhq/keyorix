#!/usr/bin/env python3
"""backtest.py — replay the re-fuzz gate's matching over merged PRs.

For each PR (file list only, no secrets) answers: would the gate trigger, which
FINDINGs and fuzz targets match, how long would replay + burst take, and was the
trigger useful. It runs no go test; runtimes come from the model below.

Input (--prs): the JSON `gh pr list --state merged --json number,files` prints,
i.e. [{"number": N, "files": [{"path": "a/b.go"}, ...]}, ...]. Fetch it with
`kgh pr list --state merged --limit 60 --json number,mergedAt,files`; the live
GitHub call is deliberately not made here so the backtest is reproducible and
testable from a fixture.

Verdict per (PR, finding), with F = the non-test .go files the finding's fix
changed (from the closure's landed commit, or the KFZ fix_prs, found in git):
  true trigger   package matches and the PR changes a file in F
  false trigger  package matches, the PR changes no file in F (same package,
                 unrelated code)
  miss           the PR changes a file in F but the gate did not match the
                 finding (its target is in another package, e.g. the fix is in a
                 dependency of the fuzz target's package)
A PR that is the finding's own fix PR is skipped for that finding.

Runtime model (estimates, not measurements, except where noted): one replay run
per unique (pkg, func) = REPLAY_S; one burst per unique target = the burst the
gate would allot (regate_lib.burst_seconds) plus BURST_OVERHEAD_S. A run that
would not fit the budget is flagged INCOMPLETE, as the gate exits 3 for it.
Measured on a warm cache, 2026-12-18: 96-seed replay of one func 6 s, one 20 s
burst 25.6 s wall (docs/fuzzing/finding-regate.md); cold CI compile is unmeasured.

Usage:
  backtest.py --prs prs.json --public [--registry DIR] [--fix-files fix.json]
              [--repo-root .] [--fuzztime 60s] [--budget 300] [--json out.json]
"""
import argparse
import json
import os
import re
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

from regate_lib import (  # noqa: E402
    BURST_OVERHEAD_S,
    burst_seconds,
    changed_packages,
    find_seeds,
    load_closure_packages,
    load_findings,
    load_gate_overrides,
    load_public_findings,
    load_target_map,
    match_findings,
    parse_duration,
    RegistryError,
    _pkg_matches,
    _read_tsv_rows,
)

REPLAY_S = 10.0   # one go test -run over all seeds of a func (measured 6 s warm)


def _is_prod_go(path: str) -> bool:
    return path.endswith(".go") and not path.endswith("_test.go")


def _git(repo_root: str, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=repo_root, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def _files_of_commit(repo_root: str, sha: str) -> list[str]:
    out = _git(repo_root, "show", "--name-only", "--format=", sha)
    return [l for l in out.splitlines() if _is_prod_go(l)]


def _pr_of_commit(repo_root: str, sha: str) -> int | None:
    m = re.search(r"\(#(\d+)\)\s*$", _git(repo_root, "log", "-1", "--format=%s", sha).strip())
    return int(m.group(1)) if m else None


def derive_fix_files(repo_root: str, registry_dir: str) -> dict[str, dict]:
    """{finding_id: {"files": [...], "pr": N|None}} from git (squash-merge commits)."""
    out: dict[str, dict] = {}
    closures_d = os.path.join(repo_root, "docs", "security-closures.d")
    if os.path.isdir(closures_d):
        for fname in sorted(os.listdir(closures_d)):
            if not fname.endswith(".tsv"):
                continue
            for cols in _read_tsv_rows(os.path.join(closures_d, fname), 5):
                sha = cols[4].strip()
                if re.fullmatch(r"[0-9a-f]{7,40}", sha) and _git(repo_root, "cat-file", "-t", sha).strip() == "commit":
                    out[cols[0].strip()] = {"files": _files_of_commit(repo_root, sha),
                                            "pr": _pr_of_commit(repo_root, sha)}
    if registry_dir:
        for fname in sorted(os.listdir(registry_dir)):
            if not (fname.startswith("KFZ-") and fname.endswith(".json")):
                continue
            with open(os.path.join(registry_dir, fname)) as fh:
                d = json.load(fh)
            files: list[str] = []
            prs: list[int] = []
            for fp in d.get("fix_prs") or []:
                n = fp.get("number") if isinstance(fp, dict) else None
                if not n:
                    continue
                prs.append(n)
                for line in _git(repo_root, "log", "--format=%H", f"--grep=(#{n})$").splitlines()[:1]:
                    files += _files_of_commit(repo_root, line)
            if files:
                out[d.get("id", fname[:-5])] = {"files": sorted(set(files)), "pr": prs[0] if prs else None,
                                                "prs": prs}
    return out


def estimate_runtime(targets: list[tuple[str, str]], seeds_of, fuzz_s: float, budget_s: float):
    """(seconds, incomplete) for the unique (pkg, func) targets of one PR."""
    t = REPLAY_S * sum(1 for pkg, func in targets if seeds_of(pkg, func))
    incomplete = False
    left = len(targets)
    for _ in targets:
        rem = (budget_s - t) if budget_s else float("inf")
        b = burst_seconds(fuzz_s, rem, left)
        left -= 1
        if b is None:
            incomplete = True
            continue
        t += b + BURST_OVERHEAD_S
    return t, incomplete


def backtest(prs, findings, fix_info, history_pkgs, seeds_of, fuzz_s=60.0, budget_s=300.0):
    rows = []
    for pr in prs:
        files = [f["path"] if isinstance(f, dict) else f for f in pr["files"]]
        changed = changed_packages(files)
        matched = match_findings(findings, changed)
        matched_ids = {f.id for f in matched}
        targets = sorted({(t.pkg, t.func) for f in matched for t in f.targets if t.func})
        true_ids, false_ids = [], []
        for f in matched:
            info = fix_info.get(f.id)
            if info and info.get("pr") == pr["number"]:
                continue
            hit = bool(info) and bool(set(info["files"]) & set(files))
            (true_ids if hit else false_ids).append(f.id)
        missed = []
        for f in findings:
            info = fix_info.get(f.id)
            if (f.id in matched_ids or not info or info.get("pr") == pr["number"]
                    or f.disposition != "active"):
                continue
            if set(info["files"]) & set(files):
                missed.append(f.id)
        secs, incomplete = estimate_runtime(targets, seeds_of, fuzz_s, budget_s) if targets else (0.0, False)
        in_history = any(_pkg_matches(changed, h) or any(c == h or c.startswith(h + "/") for c in changed)
                         for h in history_pkgs)
        rows.append({
            "pr": pr["number"], "files": len(files), "triggers": bool(matched),
            "findings": sorted(matched_ids), "targets": [f"{p}:{fn}" for p, fn in targets],
            "true": sorted(true_ids), "false": sorted(false_ids), "missed": sorted(missed),
            "est_seconds": round(secs), "incomplete": incomplete,
            "history_path": in_history,
        })
    return rows


def _quantile(vals, q):
    if not vals:
        return 0
    vals = sorted(vals)
    return vals[min(len(vals) - 1, int(q * len(vals)))]


def summarize(rows) -> dict:
    trig = [r for r in rows if r["triggers"]]
    secs = [r["est_seconds"] for r in trig]
    return {
        "prs": len(rows),
        "triggered": len(trig),
        "triggered_with_a_fuzz_target": sum(1 for r in trig if r["targets"]),
        "triggered_package_only_nothing_runs": sum(1 for r in trig if not r["targets"]),
        "true_trigger_prs": sum(1 for r in trig if r["true"]),
        # a PR that only matches because it is a finding's own fix is neither
        "false_trigger_prs": sum(1 for r in trig if r["false"] and not r["true"]),
        "own_fix_prs": sum(1 for r in trig if not r["false"] and not r["true"]),
        "prs_with_a_miss": sum(1 for r in rows if r["missed"]),
        "history_path_prs": sum(1 for r in rows if r["history_path"]),
        "history_path_prs_without_gate": sum(1 for r in rows if r["history_path"] and not r["triggers"]),
        "incomplete_prs": sum(1 for r in rows if r["incomplete"]),
        "est_seconds_triggered": {"p50": _quantile(secs, .5), "p90": _quantile(secs, .9),
                                  "max": max(secs, default=0), "sum": sum(secs)},
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prs", required=True)
    ap.add_argument("--public", action="store_true")
    ap.add_argument("--registry")
    ap.add_argument("--fix-files", help="JSON {finding_id: {files: [...], pr: N}}; default: derive from git")
    ap.add_argument("--repo-root", default=os.getcwd())
    ap.add_argument("--targets-d", default=os.path.join(_HERE, "..", "targets.d"))
    ap.add_argument("--gate-d", default=os.path.join(_HERE, "gate.d"))
    ap.add_argument("--fuzztime", default="60s")
    ap.add_argument("--budget", type=float, default=300.0)
    ap.add_argument("--json", help="write per-PR rows + summary here")
    args = ap.parse_args(argv)
    if not args.public and not args.registry:
        print("ERROR: --public or --registry required", file=sys.stderr)
        return 2
    try:
        with open(args.prs) as fh:
            prs = json.load(fh)
        target_map = load_target_map(args.targets_d)
        findings = load_findings(args.registry, target_map) if args.registry else []
        outs, _ = load_gate_overrides(args.gate_d)
        findings = [f for f in findings if f.id not in outs]
        if args.public:
            findings += load_public_findings(args.repo_root, args.gate_d)
        if args.fix_files:
            with open(args.fix_files) as fh:
                fix_info = json.load(fh)
        else:
            fix_info = derive_fix_files(args.repo_root, args.registry or "")
    except (OSError, ValueError, RegistryError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    seed_cache: dict[tuple[str, str], bool] = {}

    def seeds_of(pkg: str, func: str) -> bool:
        if (pkg, func) not in seed_cache:
            seed_cache[(pkg, func)] = bool(find_seeds(args.repo_root, func, pkg))
        return seed_cache[(pkg, func)]

    rows = backtest(prs, findings, fix_info, load_closure_packages(args.repo_root), seeds_of,
                    parse_duration(args.fuzztime), args.budget)
    summary = summarize(rows)
    print(json.dumps(summary, indent=1))
    for r in rows:
        if r["triggers"] or r["missed"]:
            print(f"#{r['pr']}: findings={len(r['findings'])} targets={len(r['targets'])} "
                  f"true={len(r['true'])} false={len(r['false'])} missed={len(r['missed'])} "
                  f"est={r['est_seconds']}s{' INCOMPLETE' if r['incomplete'] else ''}")
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"summary": summary, "rows": rows}, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
