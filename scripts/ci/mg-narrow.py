#!/usr/bin/env python3
"""scripts/ci/mg-narrow.py -- merge_group narrowing for adr-numbers and
static-analysis (CI-MG-NARROW-1).

Both jobs are required checks, and static-analysis is needed by build-and-test,
which accepts only result == 'success'. So neither job is skipped at job level:
this script runs as the first real step of each job and tells the expensive
steps after it whether they have anything to check in this queue entry. A step
told "skip" logs why and is skipped (adr-numbers) or exits 0 (static-analysis);
the job still ends green and still reports. govulncheck is never narrowed (see
static below).

Usage:
  mg-narrow.py adr     # closures=run|skip|filter (+ closures_ledger=FILE),
                       # conformance=run|skip
  mg-narrow.py static  # gosec=all|none|<pkg dirs> (no govulncheck answer:
                       # it always runs)
  [--changed-file F]   # testing hook: the changed paths, one per line,
                       # instead of the compare API ("-" = an unavailable diff)
  [--select-json F]    # testing hook: select-affected.py --json output
                       # instead of running it
  [--out-dir D]        # where the filtered ledger goes (default $RUNNER_TEMP)
  [--github-output F]  # default $GITHUB_OUTPUT

Environment: EVENT_NAME, REPO, MG_BASE_SHA, MG_HEAD_SHA (and GH_TOKEN for gh),
ADR_TEXT_ONLY (adr mode).

Only a merge_group event can narrow; push, schedule, pull_request and
workflow_dispatch always get the full answer. On merge_group the changed list is
the compare API's MG_BASE_SHA...MG_HEAD_SHA (as the docs-guards job computes
it; the queue's ALLGREEN grouping makes that one PR). The answer is full when
the list is unavailable, empty, at the API's 300-file cap, or holds a path that
is not a plain file name. Any error in this script is also a full answer: the
outputs are written once, at the end, and every consumer treats a missing or
empty output as "run".

adr: both ledgers run in full when the diff touches docs/adr*,
docs/security-closures*, the ledger scripts, ci.yml, a go.mod/go.sum/go.work,
internal/testutil/ or this script, or when select-affected.py answers
mode=full. Otherwise a ledger row is RELEVANT when the package it names is
affected: a root-module package in select-affected.py's affected set (changed
packages plus their importers, plus packages whose code or tests name a changed
file by path); a cli-module package when cli/ changed or an affected package is
among its dependencies; a migrate/ or operator/ package when that module's
directory changed. The security-closures ledger (most of this job's time) is
then verified for its relevant rows only (closures=filter, a flat ledger of
those rows plus every manual row, handed to check-closures.sh through
CLOSURE_LEDGER), or skipped when no row is relevant. The small ADR-conformance
ledger runs whole when any of its rows is relevant, else skips. A ledger
self-test fixture (the changes job's closure_selftest_relevant test files) never
lets a ledger skip, so its calibration still runs.

static: govulncheck is not narrowed and this script gives no answer for it
(CI-MG-NARROW-FIX-1): a new advisory in the vulnerability database fails an
unchanged tree, so "this entry changed nothing govulncheck reads" is no reason
to skip it. The CI-REPLAY-1 replay found 6 merge_group runs in 30 days that
govulncheck really failed on new Go stdlib advisories (GO-2026-7037 and
others, 2026-12-11) and that this rule would have skipped. gosec has no such
outside input (its version, x/tools and the Go toolchain are pinned in ci.yml,
and it has no database), so it keeps its narrowing: gosec runs on everything when a dependency file, ci.yml (it pins the
gosec version) or the gosec installer changed; otherwise only on the
root-module packages holding a changed non-test .go file ("none" when there
are none). Packages in other modules are outside `gosec ./...` today too.
"""
import argparse
import json
import os
import re
import subprocess
import sys

COMPARE_CAP = 300
SAFE_PATH = re.compile(r"^[A-Za-z0-9._@+/-]+$")
DEPS = re.compile(r"(^|/)go\.(mod|sum|work|work\.sum)$")
SELF = "scripts/ci/mg-narrow.py"
CI_YML = ".github/workflows/ci.yml"
LEDGER_SCRIPTS = re.compile(r"^scripts/(check-closures|check-adr-conformance|closure-pkg|gen-security-closures-tsv)\.sh$")
ADR_INPUTS = re.compile(r"^docs/(adr|security-closures)|^internal/testutil/")
# The changes job's closure_selftest_relevant test-file pattern: the fixture
# tests the ledger self-tests calibrate against.
SELFTEST_FIXTURES = re.compile(r"^(internal/core|internal/securefiles|cli/internal/securefiles|migrate/internal/accessplan)/[^/]*_test\.go$")
GOSEC_INPUTS = re.compile(r"^scripts/ci/install-gosec\.sh$")
ROOT_MODULE = "github.com/keyorixhq/keyorix"
OTHER_MODULES = ("cli/", "operator/", "migrate/")


def log(msg):
    print(f"mg-narrow: {msg}", file=sys.stderr, flush=True)


def changed_paths(args):
    """(paths, None) or (None, why the diff is unusable)."""
    if args.changed_file:
        with open(args.changed_file, encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
        if lines == ["-"]:
            return None, "changed list unavailable (test hook)"
        files, count = sorted(set(lines)), len(lines)
    else:
        base, head, repo = (os.environ.get(k, "") for k in ("MG_BASE_SHA", "MG_HEAD_SHA", "REPO"))
        if not (base and head and repo):
            return None, "MG_BASE_SHA, MG_HEAD_SHA or REPO is empty"
        log(f"comparing {base}...{head} in {repo}")
        try:
            raw = subprocess.run(["gh", "api", f"repos/{repo}/compare/{base}...{head}"],
                                 capture_output=True, text=True, check=True, timeout=120).stdout
            entries = json.loads(raw).get("files") or []
        except Exception as exc:  # noqa: BLE001 -- any failure means "run everything"
            return None, f"compare API failed ({type(exc).__name__}: {exc})"
        count = len(entries)
        # A rename lists the new name; the old one is changed too.
        files = sorted({n for e in entries for n in (e.get("filename"), e.get("previous_filename")) if n})
    if count == 0:
        return None, "empty diff (unexpected for a merge group)"
    if count >= COMPARE_CAP:
        return None, f"{count} changed files (the compare API caps at {COMPARE_CAP}, the list may be partial)"
    bad = [f for f in files if not SAFE_PATH.match(f)]
    if bad:
        return None, f"changed path {bad[0]!r} is not a plain file name"
    return files, None


def first(files, pred):
    return next((f for f in files if pred(f)), None)


def ledger_rows():
    """(closures, conformance): the rows of each ledger as column lists."""
    def parse(lines):
        return [ln.split("\t") for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    closures = subprocess.run(["scripts/gen-security-closures-tsv.sh", "--stdout"],
                              capture_output=True, text=True, check=True).stdout.splitlines()
    conformance = []
    with open("docs/adr-conformance-enforced.tsv", encoding="utf-8") as fh:
        conformance += fh.read().splitlines()
    conf_d = "docs/adr-conformance-enforced.d"
    for name in sorted(os.listdir(conf_d)):
        if name.endswith(".tsv"):
            with open(os.path.join(conf_d, name), encoding="utf-8") as fh:
                conformance += fh.read().splitlines()
    return parse(closures), parse(conformance)


def runs_test(row):
    return len(row) > 3 and row[3] in ("default-ci", "pg-gated")


def select_affected(args, files):
    if args.select_json:
        with open(args.select_json, encoding="utf-8") as fh:
            return json.load(fh)
    out = subprocess.run([sys.executable, "scripts/ci/select-affected.py", "--json", "--changed", *files],
                         capture_output=True, text=True, check=True, timeout=600)
    sys.stderr.write(out.stderr)
    return json.loads(out.stdout)


def cli_deps(pkg):
    """Import paths a cli-module package depends on (cli has its own go.mod)."""
    rel = "./" + pkg[len("./cli/"):]
    env = {**os.environ, "GOWORK": "off"}
    out = subprocess.run(["go", "list", "-deps", "-f", "{{.ImportPath}}", rel],
                         cwd="cli", capture_output=True, text=True, check=True, env=env).stdout
    return set(out.split())


def relevance(files, affected):
    """pkg -> why it is relevant (or None), for the ./pkg values ledger rows name."""
    cache = {}

    def why(pkg):
        if pkg in cache:
            return cache[pkg]
        r = None
        mod = next((m for m in OTHER_MODULES if pkg.startswith("./" + m)), None)
        if mod is None:
            imp = ROOT_MODULE + pkg[1:]
            r = f"{imp} is affected" if imp in affected else None
        elif mod in ("migrate/", "operator/"):
            hit = first(files, lambda f: f.startswith(mod))
            r = f"{hit} changed in its module" if hit else None
        else:
            hit = first(files, lambda f: f.startswith("cli/"))
            if hit:
                r = f"{hit} changed in its module"
            elif affected:
                dep = sorted(affected & cli_deps(pkg))
                r = f"it depends on affected {dep[0]}" if dep else None
        cache[pkg] = r
        return r
    return why


def decide_adr(args, files):
    full = {"closures": "run", "closures_ledger": "", "conformance": "run"}
    if os.environ.get("ADR_TEXT_ONLY") == "true":
        return full, "adr_text_only: the ledger steps already skip on their own condition"
    hit = first(files, lambda f: f in (CI_YML, SELF) or DEPS.search(f) or LEDGER_SCRIPTS.match(f) or ADR_INPUTS.match(f))
    if hit:
        return full, f"{hit} is a ledger input: both ledgers run in full"
    sel = select_affected(args, files)
    if sel.get("mode") != "selected":
        return full, f"select-affected.py answered mode={sel.get('mode')} ({sel.get('reason')}): both ledgers run in full"
    affected = set(sel.get("affected") or [])
    fixture = first(files, SELFTEST_FIXTURES.match)
    why = relevance(files, affected)
    closures, conformance = ledger_rows()
    out, notes = {}, [f"{len(affected)} affected package(s)"]

    keep = [r for r in closures if runs_test(r) and why(r[1])]
    tested = sum(1 for r in closures if runs_test(r))
    if keep or fixture:
        manual = [r for r in closures if not runs_test(r)]
        os.makedirs(args.out_dir, exist_ok=True)
        path = os.path.abspath(os.path.join(args.out_dir, "mg-narrow-security-closures.tsv"))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("# security-closures rows selected by scripts/ci/mg-narrow.py for this merge-queue entry\n")
            for r in keep + manual:
                fh.write("\t".join(r) + "\n")
        out["closures"], out["closures_ledger"] = "filter", path
        pkgs = sorted({r[1] for r in keep})
        notes.append(f"security closures: {len(keep)} of {tested} test rows in {len(pkgs)} package(s)"
                     + (f" ({pkgs[0]}: {why(pkgs[0])})" if pkgs else "")
                     + (f", self-test fixture {fixture} changed" if fixture else "")
                     + f", plus {len(manual)} manual row(s)")
        for p in pkgs:
            log(f"closures: {p}: {why(p)}")
    else:
        out["closures"], out["closures_ledger"] = "skip", ""
        notes.append(f"security closures skip: none of its {tested} test rows names an affected package")

    rel = next((r for r in conformance if runs_test(r) and why(r[1])), None)
    if rel or fixture:
        out["conformance"] = "run"
        notes.append("ADR conformance runs: " + (f"{rel[1]}: {why(rel[1])}" if rel else f"self-test fixture {fixture} changed"))
    else:
        out["conformance"] = "skip"
        notes.append("ADR conformance skips: none of its rows names an affected package")
    return out, "; ".join(notes)


def root_module_file(f):
    """True when f belongs to the root module (no nearer go.mod)."""
    if f.startswith(OTHER_MODULES):
        return False
    d = os.path.dirname(f)
    while d:
        if os.path.exists(os.path.join(d, "go.mod")):
            return False
        d = os.path.dirname(d)
    return True


def gosec_dirs(files):
    """./dir of every root-module package (with buildable files) that holds a changed non-test .go file."""
    dirs = sorted({"./" + os.path.dirname(f) for f in files
                   if f.endswith(".go") and not f.endswith("_test.go") and "/" in f and os.path.exists(f)
                   and root_module_file(f)
                   and not any(s == "testdata" or s.startswith(("_", ".")) for s in f.split("/")[:-1])})
    if any(f.endswith(".go") and not f.endswith("_test.go") and "/" not in f and os.path.exists(f) for f in files):
        dirs.insert(0, ".")
    if not dirs:
        return []
    out = subprocess.run(["go", "list", "-e", "-f", "{{if .GoFiles}}{{.Dir}}{{end}}", *dirs],
                         capture_output=True, text=True, check=True).stdout
    cwd = os.path.realpath(os.getcwd())
    keep = []
    for d in out.split():
        rel = os.path.relpath(os.path.realpath(d), cwd)
        keep.append("." if rel == "." else "./" + rel)
    return sorted(set(keep))


def decide_static(files):
    out, why = {}, []
    hit = first(files, lambda f: f in (CI_YML, SELF) or DEPS.search(f) or GOSEC_INPUTS.match(f))
    if hit:
        out["gosec"] = "all"
        why.append(f"gosec on ./...: {hit} changed")
    else:
        dirs = gosec_dirs(files)
        out["gosec"] = " ".join(dirs) if dirs else "none"
        why.append(f"gosec on {len(dirs)} touched root-module package(s): {out['gosec']}" if dirs else
                   "gosec skips: no root-module non-test .go file changed")
    return out, "; ".join(why)


FULL = {"adr": {"closures": "run", "closures_ledger": "", "conformance": "run"}, "static": {"gosec": "all"}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=sorted(FULL))
    ap.add_argument("--changed-file")
    ap.add_argument("--select-json")
    ap.add_argument("--out-dir", default=os.environ.get("RUNNER_TEMP") or os.environ.get("TMPDIR") or ".")
    ap.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT"))
    args = ap.parse_args()

    event = os.environ.get("EVENT_NAME", "")
    try:
        if event != "merge_group":
            out, why = FULL[args.mode], f"event {event or '<unset>'} always runs everything"
        else:
            files, unusable = changed_paths(args)
            if files is None:
                out, why = FULL[args.mode], f"{unusable}: running everything"
            else:
                log(f"{len(files)} changed path(s)")
                out, why = decide_adr(args, files) if args.mode == "adr" else decide_static(files)
    except Exception as exc:  # noqa: BLE001 -- fail open: an error must never skip a check
        out, why = FULL[args.mode], f"narrowing failed ({type(exc).__name__}: {exc}); running everything"
    log(f"{args.mode}: {' '.join(f'{k}={v}' for k, v in out.items())} -- {why}")
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            for k, v in out.items():
                fh.write(f"{k}={v}\n")
            fh.write("reason=" + why.replace("\n", " ") + "\n")
    print(json.dumps({**out, "reason": why}))


if __name__ == "__main__":
    main()
