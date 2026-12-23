#!/usr/bin/env python3
"""scripts/ci/reuse-shadow.py -- SHADOW measurement (CI-REUSE-SHADOW-1): could a
merge_group run reuse the PR head's preflight and lint results instead of
running both jobs again?

Nothing here changes what CI runs. The `reuse-shadow` job in ci.yml calls
`collect` on every merge_group run AFTER preflight and lint finished (both run
fully, as before), records what the rule below WOULD have decided, and next to
it the truth: whether the full jobs in the same run passed. The evidence for or
against ever enforcing the rule is the cell "would_reuse AND full_result ==
failure", which must stay 0 (scripts/ci/reuse-shadow-report.sh counts it).

The rule (would_reuse is true only when no reason is recorded):
  a. the latest ci.yml pull_request run of the PR head concluded `success` for
     both jobs, preflight and lint;
  b. the PR's changed files (compare merge_group.base_sha...PR head, the same
     three-dot diff GitHub shows on the PR) and main's changed files since the
     PR's merge base (compare merge_base...merge_group.base_sha; that includes
     every entry queued ahead) are both known, both below the compare API's
     300-file cap, the PR diff is not empty, and the two sets are disjoint;
  c. neither set holds a global input (GLOBAL_RE below: build-wide files whose
     change can alter preflight/lint of code it does not touch), and no Go
     package directory appears on both sides (two files of one package can
     break each other's build without overlapping);
  d. the guard-package rule of the coordinator's preflight-reuse.py: a test
     file in a package listed in scripts/ci/global-guards.txt on main's side,
     or on the PR's side while main changed Go code.
would_reuse_strict additionally refuses when BOTH sides changed Go code (a
cross-package break -- a signature change on one side, a new caller on the
other -- is not visible at file or directory level). The report shows both, so
the decision on enforcement can pick the rule whose dangerous cell is 0.

Fails toward "not reusable": a missing value, API error, unparsable ref or any
exception records would_reuse=false with an `error:` reason. `collect` always
exits 0 (see main()): a shadow measurement must never be able to fail a
merge-queue run.

Usage:
  reuse-shadow.py collect --out FILE     (CI; reads the env: of the reuse-shadow job)
  reuse-shadow.py decide --input FILE    (offline: FILE holds the "input" object)
"""
import argparse
import json
import os
import posixpath
import re
import subprocess
import sys

SCHEMA = 1
COMPARE_CAP = 300
JOBS = ("preflight", "lint")

# Global inputs. Starts from GLOBAL in the coordinator's preflight-reuse.py
# (go.mod/go.sum, Makefile, internal/testutil/, .github/workflows/,
# scripts/ci/, internal/faultstorage/, scripts/gen*/check*, *generated*) and
# adds what select-affected.py treats as FULL (go.work, buf.*, the test-leg
# scripts) plus what lint reads besides Go code (.golangci.yml) and the rest
# of generated code (*.pb.go, *.proto). All of .github/, not only workflows.
GLOBAL_BASENAMES = {"go.mod", "go.sum", "go.work", "go.work.sum", "tools.go"}
GLOBAL_RE = re.compile(
    r"^(Makefile|\.golangci\.ya?ml|buf\.yaml|buf\.gen\.yaml|buf\.work\.yaml"
    r"|scripts/ci-test-legs\.sh|scripts/ci-test-quick\.py)$"
    r"|^(\.github|internal/testutil|internal/faultstorage|scripts/ci|tools)/"
    r"|^scripts/(gen|check)[^/]*$"
    r"|\.generated\.|_generated\.|\.pb(\.gw)?\.go$|\.proto$"
)
# The one closed exemption, as in select-affected.py (CI-FULL-DATA-1): the
# guard-inputs ledger rows are tab-separated data read by a guard test, never
# compiled, vetted or linted. Its README.md and anything nested stay global.
GLOBAL_EXEMPT_RE = re.compile(r"^scripts/ci/guard-inputs\.d/[^/]+\.tsv$")


def is_global(path):
    if GLOBAL_EXEMPT_RE.search(path):
        return False
    return posixpath.basename(path) in GLOBAL_BASENAMES or bool(GLOBAL_RE.search(path))


def go_dirs(paths):
    return {posixpath.dirname(p) or "." for p in paths if p.endswith(".go")}


def is_guard_test(path, guard_dirs):
    return path.endswith("_test.go") and posixpath.dirname(path) in guard_dirs


def full_result(results, proven):
    """The truth for this run: did preflight and lint, run in full, pass?"""
    vals = [results.get(j) for j in JOBS]
    if "failure" in vals:
        return "failure"
    if any(proven.get(j) for j in JOBS):
        return "inconclusive"  # the P2 tree proof skipped the work: not a full run
    if all(v == "success" for v in vals):
        return "success"
    return "inconclusive"  # cancelled, skipped, timed out or unknown


def decide(inp):
    reasons = []
    for err in inp.get("errors") or []:
        reasons.append("error:" + err)
    checks = inp.get("pr_checks") or {}
    for job in JOBS:
        if checks.get(job) != "success":
            reasons.append(f"pr-check-not-success:{job}={checks.get(job)}")
    pr_files, main_files = inp.get("pr_files"), inp.get("main_files")
    guard_dirs = {d[2:] if d.startswith("./") else d for d in inp.get("global_guard_dirs") or []}
    disjoint = None
    strict_reasons = []
    if pr_files is None or main_files is None:
        reasons.append("files-unknown")
    elif len(pr_files) >= COMPARE_CAP or len(main_files) >= COMPARE_CAP:
        reasons.append(f"files-cap:pr={len(pr_files)},main={len(main_files)}")
    elif not pr_files:
        reasons.append("empty-pr-diff")
    else:
        F, D = set(pr_files), set(main_files)
        overlap = sorted(F & D)
        disjoint = not overlap
        if overlap:
            reasons.append("overlap:" + ",".join(overlap[:5]))
        glob = sorted(f for f in F | D if is_global(f))
        if glob:
            reasons.append("global-input:" + ",".join(glob[:5]))
        same_dir = sorted(go_dirs(F) & go_dirs(D))
        if same_dir:
            reasons.append("same-package-dir:" + ",".join(same_dir[:5]))
        main_go = any(f.endswith(".go") for f in D)
        guard = sorted(f for f in D if is_guard_test(f, guard_dirs))
        if main_go:
            guard += sorted(f for f in F if is_guard_test(f, guard_dirs))
        if guard:
            reasons.append("guard-package-test:" + ",".join(guard[:5]))
        if main_go and any(f.endswith(".go") for f in F):
            strict_reasons.append("cross-go")
    results = inp.get("results") or {}
    proven = inp.get("proven") or {}
    return {
        "schema": SCHEMA,
        "run_id": inp.get("run_id"),
        "pr": inp.get("pr"),
        "head": inp.get("head"),
        "base": inp.get("base"),
        "merge_base": inp.get("merge_base"),
        "would_reuse": not reasons,
        "would_reuse_strict": not reasons and not strict_reasons,
        "reasons": reasons,
        "strict_reasons": strict_reasons,
        "disjoint_files": disjoint,
        "pr_files_count": None if pr_files is None else len(pr_files),
        "main_files_count": None if main_files is None else len(main_files),
        "results": {j: results.get(j) for j in JOBS},
        "proven": {j: bool(proven.get(j)) for j in JOBS},
        "full_result": full_result(results, proven),
    }


# ---- collect: the GitHub side (CI only) ----

def gh_json(path):
    gh = os.environ.get("REUSE_SHADOW_GH", "gh")
    r = subprocess.run([gh, "api", path], capture_output=True, text=True, timeout=90)
    if r.returncode != 0:
        raise RuntimeError(f"gh api {path.split('?')[0]} exit {r.returncode}: {r.stderr.strip()[:200]}")
    return json.loads(r.stdout)


def compare_files(repo, base, head):
    """(merge_base, files) of base...head; files None when the list is not trustworthy."""
    c = gh_json(f"repos/{repo}/compare/{base}...{head}")
    files = []
    for f in c.get("files") or []:
        files.append(f["filename"])
        if f.get("previous_filename"):
            files.append(f["previous_filename"])
    if "files" not in c:
        files = None
    return (c.get("merge_base_commit") or {}).get("sha"), files


def pr_number(ref):
    # refs/heads/gh-readonly-queue/<branch>/pr-<N>-<base sha>, parsed as the P2 proof does
    m = re.match(r"^refs/heads/gh-readonly-queue/.+/pr-([0-9]+)-[0-9a-f]+$", ref or "")
    return int(m.group(1)) if m else None


def collect(env):
    repo, base = env.get("REPO", ""), env.get("MG_BASE_SHA", "")
    inp = {
        "run_id": env.get("RUN_ID"),
        "base": base or None,
        "results": {j: env.get(j.upper() + "_RESULT") or None for j in JOBS},
        "proven": {j: env.get("PROVEN_" + j.upper()) == "true" for j in JOBS},
        "errors": [],
        "pr_checks": {},
        "pr_files": None,
        "main_files": None,
    }
    try:
        with open(env.get("GLOBAL_GUARDS", "scripts/ci/global-guards.txt")) as fh:
            inp["global_guard_dirs"] = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    except OSError as exc:
        inp["errors"].append(f"global-guards.txt unreadable ({exc.strerror})")
    pr = pr_number(env.get("REF"))
    inp["pr"] = pr
    if pr is None or not repo or not base:
        inp["errors"].append("no PR number, repository or merge_group.base_sha")
        return inp
    try:
        head = gh_json(f"repos/{repo}/pulls/{pr}")["head"]["sha"]
        inp["head"] = head
        runs = gh_json(f"repos/{repo}/actions/workflows/ci.yml/runs?event=pull_request&head_sha={head}&per_page=1")
        if runs.get("workflow_runs"):
            jobs = gh_json(f"repos/{repo}/actions/runs/{runs['workflow_runs'][0]['id']}/jobs?filter=latest&per_page=100")
            for j in jobs.get("jobs") or []:
                if j.get("name") in JOBS:
                    inp["pr_checks"][j["name"]] = j.get("conclusion")
        merge_base, inp["pr_files"] = compare_files(repo, base, head)
        inp["merge_base"] = merge_base
        if not merge_base:
            inp["errors"].append("compare returned no merge base")
        elif merge_base == base:
            inp["main_files"] = []  # the PR already contains the group base
        else:
            _, inp["main_files"] = compare_files(repo, merge_base, base)
    except Exception as exc:  # noqa: BLE001 -- any failure means "not reusable", recorded
        inp["errors"].append(f"{type(exc).__name__}: {exc}"[:300])
    return inp


def summary_md(rec):
    lines = [
        "### Reuse shadow (CI-REUSE-SHADOW-1, records only, skips nothing)",
        "",
        f"PR #{rec['pr']} head `{rec['head']}`: would_reuse=**{rec['would_reuse']}** "
        f"(strict {rec['would_reuse_strict']}), full_result=**{rec['full_result']}**",
        "",
        "Reasons: " + ("; ".join(rec["reasons"] + rec["strict_reasons"]) or "none"),
        "",
        "```json",
        json.dumps(rec, sort_keys=True),
        "```",
        "",
    ]
    return "\n".join(lines)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--out", required=True)
    d = sub.add_parser("decide")
    d.add_argument("--input", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "decide":
        with open(args.input) as fh:
            data = json.load(fh)
        print(json.dumps(decide(data.get("input", data)), sort_keys=True))
        return 0
    # collect: always exit 0. The step also has continue-on-error, but a crash
    # here must still leave a record that says why, not silently nothing.
    try:
        rec = decide(collect(os.environ))
    except Exception as exc:  # noqa: BLE001
        rec = decide({"errors": [f"collect crashed: {type(exc).__name__}: {exc}"[:300]]})
    line = json.dumps(rec, sort_keys=True)
    print("REUSE-SHADOW " + line)
    try:
        with open(args.out, "w") as fh:
            fh.write(line + "\n")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
                fh.write(summary_md(rec))
    except OSError as exc:
        print(f"reuse-shadow: could not write the record ({exc}); the log line above is the record", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
