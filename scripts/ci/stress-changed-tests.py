#!/usr/bin/env python3
"""Report-only stress run of the Go tests a PR adds or changes (STRESS-CHANGED-1).

    python3 scripts/ci/stress-changed-tests.py --base origin/main --head HEAD
            [--repo DIR] [--count 5] [--cpu 1,2] [--timeout 10m] [--run] [--race]

Defect class: a new or edited test that is flaky (timing under CPU starvation,
port pick-then-bind, timer retention) passes once in PR CI and then fails in the
merge queue, where it ejects other PRs; most queue flakes in 2026-12 were
tests younger than a week. Running the changed tests a few times, on one and
two CPUs, in the PR catches that class before the queue does.

Method:
  1. diff the merge base of BASE and HEAD against HEAD with -U0 over *_test.go;
  2. map every added/changed line to the top-level `func TestXxx` / `func FuzzXxx`
     that contains it (a function starts at its `func` line and ends at the next
     line that is exactly `}`, which holds for gofmt'ed code); a new file selects
     all its tests;
  3. group the selected names by package directory and print (or with --run
     execute) `go test -count=N -cpu C -run '^(A|B)$' ./dir` per package.

Output is a Markdown report on stdout; progress and errors go to stderr.
Exit 0 whatever the test result (report-only); --fail-on-hits makes a failing
stress run exit 1 for the day this is promoted. Exit 2 is a tool failure.

Not covered: tests in files with a build tag (run without the tag, so go skips
them), helpers changed without the test body changing, subtests renamed inside
an unchanged function, and Postgres-only tests. Only the changed test is
stressed, not the code it covers.
"""
import argparse
import os
import re
import subprocess
import sys

NAME_RE = re.compile(r"^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), r.stderr.strip()))
    return r.stdout


def changed_ranges(repo, base, head):
    """{path: [(start, end)]} of added/changed lines in *_test.go; None = whole new file."""
    mb = git(repo, "merge-base", base, head).strip()
    names = git(repo, "diff", "--name-status", "--diff-filter=AM", mb, head, "--", "*_test.go")
    out = {}
    for line in names.splitlines():
        status, _, path = line.partition("\t")
        if status.startswith("A"):
            out[path] = None
    diff = git(repo, "diff", "-U0", "--diff-filter=M", mb, head, "--", "*_test.go")
    cur = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            p = line[4:]
            cur = p[2:] if p.startswith("b/") else None
            if cur is not None and cur not in out:
                out[cur] = []
        elif cur is not None and out.get(cur) is not None:
            m = HUNK_RE.match(line)
            if m:
                start = int(m.group(1))
                n = int(m.group(2)) if m.group(2) is not None else 1
                if n > 0:
                    out[cur].append((start, start + n - 1))
    return out


def test_functions(text):
    """[(name, first_line, last_line)] of top-level Test*/Fuzz* functions."""
    lines = text.splitlines()
    funcs = []
    i = 0
    while i < len(lines):
        m = NAME_RE.match(lines[i])
        if m:
            j = i
            while j < len(lines) and lines[j] != "}":
                j += 1
            funcs.append((m.group(1), i + 1, j + 1))
            i = j
        i += 1
    return funcs


def select(repo, base, head):
    """{package_dir: sorted names}."""
    pkgs = {}
    for path, ranges in changed_ranges(repo, base, head).items():
        try:
            text = git(repo, "show", "%s:%s" % (head, path))
        except RuntimeError:
            continue
        for name, a, b in test_functions(text):
            if ranges is None or any(s <= b and e >= a for s, e in ranges):
                pkgs.setdefault(os.path.dirname(path) or ".", set()).add(name)
    return {k: sorted(v) for k, v in sorted(pkgs.items())}


def command(pkg, names, count, cpu, timeout, race):
    cmd = ["go", "test", "-count=%d" % count, "-cpu", cpu, "-timeout", timeout,
           "-run", "^(%s)$" % "|".join(names)]
    if race:
        cmd.append("-race")
    cmd.append("./" + pkg if pkg != "." else ".")
    return cmd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--count", type=int, default=5)
    ap.add_argument("--cpu", default="1,2")
    ap.add_argument("--timeout", default="10m")
    ap.add_argument("--race", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--fail-on-hits", action="store_true")
    ap.add_argument("--max-tests", type=int, default=40,
                    help="list only, do not run, when more tests than this are selected")
    a = ap.parse_args()
    try:
        sel = select(a.repo, a.base, a.head)
    except RuntimeError as e:
        print("stress-changed-tests: %s" % e, file=sys.stderr)
        return 2
    total = sum(len(v) for v in sel.values())
    print("### Stress run of changed tests (report-only)\n")
    if not sel:
        print("No added or changed Test/Fuzz functions.")
        return 0
    do_run = a.run and total <= a.max_tests
    if a.run and not do_run:
        print("%d tests selected, over --max-tests %d: listed, not run.\n" % (total, a.max_tests))
    failed = False
    for pkg, names in sel.items():
        cmd = command(pkg, names, a.count, a.cpu, a.timeout, a.race)
        print("- `%s` (%d tests): `%s`" % (pkg, len(names), " ".join(cmd)))
        if do_run:
            r = subprocess.run(cmd, cwd=a.repo, capture_output=True, text=True)
            tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-25:])
            if r.returncode != 0:
                failed = True
                print("  - **FAILED** (exit %d): a changed test did not pass %d runs on cpu %s"
                      % (r.returncode, a.count, a.cpu))
                print("\n```\n%s\n```" % tail)
            else:
                print("  - ok")
    return 1 if (failed and a.fail_on_hits) else 0


if __name__ == "__main__":
    sys.exit(main())
