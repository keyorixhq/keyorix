#!/usr/bin/env python3
"""scripts/ci/check-fail-to-pass.py -- fail-to-pass check for security-fix PRs
(FAIL-TO-PASS-1). REPORT-ONLY unless KEYORIX_FAIL_TO_PASS_ENFORCE=1.

A security fix needs a test that is red without the fix and green with it. The
commonest review finding on such PRs is a test that does not exercise the fix
(or an oracle that was weakened): it is green on the base tree too. This script
checks exactly that, mechanically:

  1. The PR must be a security fix: title `fix(security)...`, `fix(...security...)`
     or `security(...)`, or a label `security`/`security-fix` (--force overrides).
  2. Test functions added or changed by the diff (Test*/Fuzz* in *_test.go,
     new-side hunks mapped onto function spans in the head file) are collected.
  3. A tree is exported with `git archive` (not `git worktree`: sandboxed
     sessions cannot write .git/config): the HEAD tree, then every changed
     NON-TEST file is put back to its BASE content (an added file is deleted,
     a deleted or modified one is restored). Test files and test support
     (`*_test.go`, anything under `testdata/` or `testutil/`) stay at HEAD:
     that is "the base tree with the PR's non-test code reverted".
  4. Those tests run on that tree, one `go test -json -run '^(A|B)$'` per
     package (-vet=off, -count=1, GOFLAGS minus -trimpath, per-package timeout).

Verdict per test (a Fuzz* target runs its seed corpus, f.Add seeds plus
testdata/fuzz/<Name>/*, exactly like `go test` does; kind is shown as `fuzz`):
  red              FAILED on base                     -- what a fix test must do
  GREEN-ON-BASE    NEW test (no such func at base) PASSED on base -- FINDING: proves nothing
  control-green    NEW test marked `// fail-to-pass: control` (within 3 lines above the
                   func) passed on base: a positive control / calibration test that is
                   meant to stay green (e.g. "a good archive still restores"). Counted
                   and listed, never a finding; a marked test that is red is just red.
  changed-green    an EXISTING test the PR edited passed on base -- informational only
                   (edited tests are usually regression pins; shown so a weakened
                   oracle is at least visible, never counted as a finding)
  compile-fail     does not compile on base           -- UNVERIFIABLE ("pass-by-
                   compile": it can only be red because an API the fix adds is
                   missing; first compiler line is shown)
  skipped          t.Skip on base (PG-gated, -short ...) -- UNVERIFIABLE
  timeout          package hit the timeout            -- UNVERIFIABLE
  not-run          no event: build-tagged file, budget exhausted, or no package
                   found                              -- UNVERIFIABLE
Changed lines outside any Test*/Fuzz* function (helpers, fixtures, vars) are
listed as `unmapped`: the script does not know which tests they feed.

What it does NOT do: judge whether a red test is red for the RIGHT reason (a
compile error or an unrelated panic is red too: read the shown reason), run
tests under build tags, run non-Go tests, or look at tests the PR did not
touch. With --verify-head the same tests also run on the HEAD tree
(`head=pass|FAIL|...` column) so a test red on both is visible; CI already runs
the head tree, so it is off by default.

Usage (--merge is for replaying merged PRs):
  check-fail-to-pass.py (--base REF --head REF | --merge COMMIT) [--title T] [--labels a,b] [--force]
                        [--repo DIR] [--json FILE] [--verify-head]
                        [--test-timeout 5m] [--max-packages 25] [--max-seconds 1500]
                        [--keep]
  PR_TITLE / PR_LABELS in the environment are used when --title / --labels are absent.

Exit code: 0 always (report-only). With KEYORIX_FAIL_TO_PASS_ENFORCE=1: 1 when
any test is GREEN-ON-BASE; unverifiable tests never fail it. 2 on a usage error
or an internal error that stops the run (also under report-only: an error is
printed as ERROR, never reported as a clean pass).

Logging: every action and skip is appended to $KLOG_FILE (default
$HOME/proj/prompts/watchdog/check-fail-to-pass.log when that directory exists;
KLOG_FILE=/dev/null in tests) and echoed to stderr.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

NAME = "check-fail-to-pass"
TEST_FUNC_RE = re.compile(r"^func (Test|Fuzz)([A-Za-z0-9_]*)\(\s*\w+\s+\*testing\.(T|F)\s*\)")
CONTROL_RE = re.compile(r"^//\s*fail-to-pass:\s*control\b")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
SECURITY_TITLE_RE = re.compile(
    r"^\s*(fix\([^)]*security[^)]*\)|fix\(security\)|security(\([^)]*\))?\s*:|fix\(security\)\([^)]*\))",
    re.IGNORECASE)
SECURITY_LABELS = {"security", "security-fix", "type:security"}


def _log_path():
    p = os.environ.get("KLOG_FILE")
    if p:
        return p
    d = os.path.join(os.environ.get("HOME", ""), "proj", "prompts", "watchdog")
    return os.path.join(d, NAME + ".log") if os.path.isdir(d) else None


def log(msg, act=False):
    line = "%s %s: %s%s" % (datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            NAME, "ACT " if act else "", msg)
    print(line, file=sys.stderr)
    p = _log_path()
    if p:
        try:
            with open(p, "a") as f:
                f.write(line + "\n")
        except OSError:
            pass  # fails open, like klog


class Fatal(Exception):
    pass


def run(args, cwd=None, env=None, timeout=None, check=True, binary=False):
    try:
        r = subprocess.run(args, cwd=cwd, env=env, timeout=timeout, capture_output=True,
                           text=not binary)
    except subprocess.TimeoutExpired as e:
        raise Fatal("timeout after %ss: %s" % (timeout, " ".join(args[:4])))
    if check and r.returncode != 0:
        err = r.stderr if not binary else r.stderr.decode("utf-8", "replace")
        raise Fatal("%s failed (%d): %s" % (" ".join(args[:4]), r.returncode, err.strip()[:300]))
    return r


def git(repo, *args, binary=False, check=True):
    return run(["git", "-C", repo] + list(args), binary=binary, check=check)


def is_security_fix(title, labels):
    if title and SECURITY_TITLE_RE.search(title):
        return True
    return bool({l.strip().lower() for l in labels} & SECURITY_LABELS)


def is_test_support(path):
    parts = path.split("/")
    return path.endswith("_test.go") or "testdata" in parts or "testutil" in parts


def parse_duration(s):
    m = re.fullmatch(r"(\d+)(s|m|h)", s)
    if not m:
        raise Fatal("bad duration %r (use 90s, 5m, 1h)" % s)
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]


def changed_files(repo, base, head):
    """[(status, path)] with renames split into D+A (so a rename reverts cleanly)."""
    out = git(repo, "diff", "--name-status", "--no-renames", "-z", base, head).stdout
    items = out.split("\0")
    res = []
    i = 0
    while i + 1 < len(items):
        res.append((items[i][:1], items[i + 1]))
        i += 2
    return res


def func_spans(text):
    """[(name, kind, start, end, is_control)] 1-based inclusive for top-level Test*/Fuzz* funcs."""
    lines = text.split("\n")
    spans = []
    i = 0
    while i < len(lines):
        m = TEST_FUNC_RE.match(lines[i])
        if m:
            j = i
            if not lines[i].rstrip().endswith("}"):
                j = i + 1
                while j < len(lines) and not lines[j].startswith("}"):
                    j += 1
            spans.append(("%s%s" % (m.group(1), m.group(2)), "fuzz" if m.group(1) == "Fuzz" else "test",
                          i + 1, min(j + 1, len(lines)),
                          any(CONTROL_RE.match(x.strip()) for x in lines[max(0, i - 3):i])))
            i = j + 1
        else:
            i += 1
    return spans


def changed_new_lines(repo, base, head, path):
    """Set of new-side line numbers a hunk adds, plus the anchor line of a pure deletion."""
    out = git(repo, "diff", "-U0", "--no-renames", base, head, "--", path).stdout
    lines = set()
    for ln in out.split("\n"):
        m = HUNK_RE.match(ln)
        if not m:
            continue
        start = int(m.group(3))
        cnt = 1 if m.group(4) is None else int(m.group(4))
        if cnt == 0:
            lines.add(start)  # lines were removed after `start`: the function around it changed
        else:
            lines.update(range(start, start + cnt))
    return lines


def _exists_at(repo, rev, d, name):
    """True when a func <name>( is declared in a *_test.go file of directory d at rev."""
    r = git(repo, "grep", "-l", "-E", "^func %s\\(" % name, rev, "--", d + "/*_test.go", check=False)
    return r.returncode == 0 and bool(r.stdout.strip())


def collect_tests(repo, base, head, files):
    """-> (tests, unmapped, tagged). tests: {(dir, name): {kind, file}}."""
    tests, unmapped, tagged = {}, [], {}
    for status, path in files:
        if not path.endswith("_test.go") or status == "D":
            continue
        text = git(repo, "show", "%s:%s" % (head, path)).stdout
        if re.search(r"^//go:build ", text, re.MULTILINE):
            tagged[path] = re.search(r"^//go:build (.*)$", text, re.MULTILINE).group(1)
        changed = changed_new_lines(repo, base, head, path) if status == "M" else set(range(1, text.count("\n") + 2))
        spans = func_spans(text)
        covered = set()
        for name, kind, s, e, ctl in spans:
            if any(s <= n <= e for n in changed):
                d = os.path.dirname(path) or "."
                tests[(d, name)] = {"kind": kind, "file": path, "new": not _exists_at(repo, base, d, name),
                                    "control": ctl}
            covered.update(range(s, e + 1))
        rest = sorted(n for n in changed if n not in covered)
        if rest:
            src = text.split("\n")
            real = [n for n in rest if 0 < n <= len(src) and src[n - 1].strip()
                    and not src[n - 1].lstrip().startswith(("//", "import", "package", ")", "(", "\"", "}"))]
            if real:
                unmapped.append({"file": path, "lines": len(real), "first": real[0]})
    return tests, unmapped, tagged


def export_tree(repo, rev, dest):
    p1 = subprocess.Popen(["git", "-C", repo, "archive", rev], stdout=subprocess.PIPE)
    p2 = subprocess.run(["tar", "-x", "-C", dest], stdin=p1.stdout, capture_output=True)
    p1.stdout.close()
    if p1.wait() != 0 or p2.returncode != 0:
        raise Fatal("git archive %s failed: %s" % (rev, p2.stderr.decode("utf-8", "replace")[:200]))


def revert_non_test(repo, base, files, dest):
    """Put every changed non-test file back to BASE. Returns (reverted, kept_support)."""
    reverted, kept = 0, 0
    for status, path in files:
        if is_test_support(path):
            kept += 1
            continue
        target = os.path.join(dest, path)
        if status == "A":
            if os.path.lexists(target):
                os.remove(target)
        else:
            blob = git(repo, "show", "%s:%s" % (base, path), binary=True).stdout
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if os.path.lexists(target):
                os.remove(target)
            with open(target, "wb") as f:
                f.write(blob)
        reverted += 1
    return reverted, kept


def module_root(tree, reldir):
    d = reldir
    while True:
        if os.path.isfile(os.path.join(tree, d, "go.mod")):
            return d
        if d in ("", "."):
            return None
        d = os.path.dirname(d) or "."


def run_package(tree, mod, reldir, names, timeout_s):
    """-> {name: (verdict, detail)} for one package, verdict in pass/fail/skip/compile/timeout/notrun."""
    env = dict(os.environ)
    flags = [f for f in env.get("GOFLAGS", "").split() if f != "-trimpath"]
    env["GOFLAGS"] = " ".join(flags)
    pkg = "./" + os.path.relpath(reldir, mod) if os.path.relpath(reldir, mod) != "." else "."
    cmd = ["go", "test", "-json", "-vet=off", "-count=1", "-timeout", "%ds" % timeout_s,
           "-run", "^(%s)$" % "|".join(sorted(names)), pkg]
    try:
        r = subprocess.run(cmd, cwd=os.path.join(tree, mod), env=env, capture_output=True, text=True,
                           timeout=timeout_s + 120)
    except subprocess.TimeoutExpired:
        return {n: ("timeout", "go test did not return within %ds" % (timeout_s + 120)) for n in names}
    final, build_err, timed_out, pkg_fail = {}, [], False, False
    skip_reason = {}
    for raw in r.stdout.split("\n"):
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        act, test, out = ev.get("Action"), ev.get("Test"), ev.get("Output", "")
        if act == "build-output":
            build_err.append(out.strip())
        if act == "build-fail" or "[build failed]" in out or "[setup failed]" in out:
            pkg_fail = True
        if "panic: test timed out" in out:
            timed_out = True
        if test and "/" not in test:
            if act in ("pass", "fail", "skip"):
                final[test] = act
            elif act == "output" and test in names and "SKIP" in out.upper() and test not in skip_reason:
                skip_reason[test] = out.strip()[:100]
    first_err = next((l for l in build_err if l and not l.startswith("#")), "")[:160]
    stderr_hint = next((l for l in r.stderr.strip().split("\n") if l.strip()), "")[:160]
    res = {}
    for n in names:
        v = final.get(n)
        if v:
            res[n] = ({"pass": "pass", "fail": "fail", "skip": "skip"}[v], skip_reason.get(n, "") if v == "skip" else "")
        elif pkg_fail and not final:
            res[n] = ("compile", first_err or "package did not build")
        elif timed_out:
            res[n] = ("timeout", "package hit -timeout %ds" % timeout_s)
        elif build_err and not final:
            res[n] = ("compile", first_err or "package did not build")
        elif not final and stderr_hint:
            res[n] = ("notrun", "go test produced no test event, stderr: %s" % stderr_hint)
        else:
            res[n] = ("notrun", "no test event (build constraint, or name not found by go test)")
    return res


def verdict_label(v):
    return {"fail": "red", "pass": "GREEN-ON-BASE", "skip": "skipped", "compile": "compile-fail",
            "timeout": "timeout", "notrun": "not-run"}[v]


def main(argv=None):
    ap = argparse.ArgumentParser(description="fail-to-pass check for security-fix PRs (report-only)")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--merge", help="a merge commit of a merged PR: base = merge-base of its parents, head = parent 2")
    ap.add_argument("--title", default=os.environ.get("PR_TITLE", ""))
    ap.add_argument("--labels", default=os.environ.get("PR_LABELS", ""))
    ap.add_argument("--force", action="store_true", help="treat the PR as a security fix whatever its title")
    ap.add_argument("--json")
    ap.add_argument("--verify-head", action="store_true")
    ap.add_argument("--test-timeout", default="5m")
    ap.add_argument("--max-packages", type=int, default=25)
    ap.add_argument("--max-seconds", type=int, default=1500)
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args(argv)
    t0 = time.time()
    repo = os.path.abspath(a.repo)
    enforce = os.environ.get("KEYORIX_FAIL_TO_PASS_ENFORCE") == "1"
    try:
        labels = [l for l in a.labels.split(",") if l.strip()]
        if a.merge:
            ps = git(repo, "rev-list", "--parents", "-n", "1", a.merge).stdout.split()[1:]
            if len(ps) != 2:
                raise Fatal("--merge %s is not a merge commit with two parents" % a.merge)
            a.base = git(repo, "merge-base", ps[0], ps[1]).stdout.strip()
            a.head = ps[1]
        if not a.base:
            raise Fatal("--base REF (or --merge COMMIT) is required")
        head = git(repo, "rev-parse", "--verify", a.head + "^{commit}").stdout.strip()
        # the PR's own change is merge-base..head: a base that moved on (main) must not show up as the PR's diff
        base = git(repo, "merge-base", a.base, head).stdout.strip()
        print("fail-to-pass: base=%s head=%s title=%r" % (base[:10], head[:10], a.title))
        if not (a.force or is_security_fix(a.title, labels)):
            log("skip: not a security fix (title=%r labels=%s)" % (a.title, labels))
            print("fail-to-pass: SKIP not a security fix (title/labels do not match; --force overrides)")
            return 0
        files = changed_files(repo, base, head)
        non_test = [p for s, p in files if not is_test_support(p)]
        tests, unmapped, tagged = collect_tests(repo, base, head, files)
        if not tests:
            log("skip: no Test*/Fuzz* function added or changed (%d files)" % len(files))
            print("fail-to-pass: NO-TESTS the diff adds or changes no Test*/Fuzz* function%s" % (
                "" if not unmapped else "; %d test file(s) changed only outside test functions" % len(unmapped)))
            _dump(a.json, base, head, a.title, [], unmapped, tagged, time.time() - t0, "no-tests")
            return 0
        if not non_test:
            log("skip: test-only diff, nothing to revert")
            print("fail-to-pass: TEST-ONLY the diff has no non-test change to revert; nothing to judge")
            _dump(a.json, base, head, a.title, [], unmapped, tagged, time.time() - t0, "test-only")
            return 0
        timeout_s = parse_duration(a.test_timeout)
        work = tempfile.mkdtemp(prefix="f2p-", dir=os.environ.get("TMPDIR") or None)
        log("export base-reverted tree into %s" % work, act=True)
        rows = []
        try:
            heads = {}
            if a.verify_head:
                hdir = os.path.join(work, "head")
                os.makedirs(hdir)
                export_tree(repo, head, hdir)
                heads = _run_all(hdir, tests, timeout_s, a.max_packages, a.max_seconds, t0, "head")
            bdir = os.path.join(work, "base")
            os.makedirs(bdir)
            export_tree(repo, head, bdir)
            rev, kept = revert_non_test(repo, base, files, bdir)
            log("reverted %d non-test files to base, kept %d test files/support at head" % (rev, kept), act=True)
            res = _run_all(bdir, tests, timeout_s, a.max_packages, a.max_seconds, t0, "base")
        finally:
            if a.keep:
                log("kept %s" % work)
            else:
                shutil.rmtree(work, ignore_errors=True)
        fuzz_seeds = {p for s, p in files if "/testdata/fuzz/" in p}
        for (d, name), info in sorted(tests.items()):
            v, detail = res.get((d, name), ("notrun", "not scheduled"))
            if info["file"] in tagged and v == "notrun":
                detail = "build constraint //go:build %s: not run (no tags passed)" % tagged[info["file"]]
            label = verdict_label(v)
            if label == "GREEN-ON-BASE" and info.get("control"):
                label = "control-green"  # `// fail-to-pass: control` above the func: deliberate green-on-base control
            elif label == "GREEN-ON-BASE" and not info["new"]:
                label = "changed-green"  # an existing test edited by the PR: green on base is normal, not a finding
            row = {"package": d, "test": name, "kind": info["kind"], "file": info["file"],
                   "new": info["new"], "base": label, "detail": detail}
            if info["kind"] == "fuzz":
                row["new_seed_files"] = sorted(p for p in fuzz_seeds if "/%s/" % name in p)
            if a.verify_head:
                hv = heads.get((d, name), ("notrun", ""))[0]
                row["head"] = {"pass": "pass", "fail": "FAIL"}.get(hv, hv)
            rows.append(row)
        _print_table(rows, unmapped, a.verify_head)
        green = [r for r in rows if r["base"] == "GREEN-ON-BASE"]
        unver = [r for r in rows if r["base"] in ("compile-fail", "skipped", "timeout", "not-run")]
        red = [r for r in rows if r["base"] == "red"]
        secs = time.time() - t0
        chg = [r for r in rows if r["base"] == "changed-green"]
        print("fail-to-pass: SUMMARY tests=%d red=%d green-on-base=%d changed-green=%d control-green=%d unverifiable=%d unmapped-files=%d runtime=%.0fs mode=%s" % (
            len(rows), len(red), len(green), len(chg), len([r for r in rows if r["base"] == "control-green"]), len(unver), len(unmapped), secs, "ENFORCE" if enforce else "report-only"))
        _dump(a.json, base, head, a.title, rows, unmapped, tagged, secs, "ok")
        if green:
            log("FINDING %d green-on-base: %s" % (len(green), ", ".join(r["test"] for r in green)))
            if enforce:
                return 1
        return 0
    except Fatal as e:
        log("ERROR %s" % e)
        print("fail-to-pass: ERROR %s" % e)
        return 2


def _run_all(tree, tests, timeout_s, max_pkgs, max_s, t0, label):
    by_pkg = {}
    for (d, name) in tests:
        by_pkg.setdefault(d, []).append(name)
    res = {}
    for i, (d, names) in enumerate(sorted(by_pkg.items())):
        mod = module_root(tree, d)
        if mod is None:
            out = {n: ("notrun", "no go.mod above %s" % d) for n in names}
        elif i >= max_pkgs or time.time() - t0 > max_s:
            log("skip package %s: budget exhausted (--max-packages/--max-seconds)" % d)
            out = {n: ("notrun", "budget exhausted") for n in names}
        else:
            log("go test %s: %s (%d tests)" % (label, d, len(names)), act=True)
            out = run_package(tree, mod, d, names, timeout_s)
        for n, v in out.items():
            res[(d, n)] = v
    return res


def _print_table(rows, unmapped, verify_head):
    print("%-14s %-9s %-5s %s" % ("base", "head" if verify_head else "", "kind", "test (package) [reason]"))
    for r in rows:
        print("%-14s %-9s %-5s %s (%s)%s" % (r["base"], r.get("head", ""), r["kind"], r["test"], r["package"],
                                              " [%s]" % r["detail"] if r["detail"] else ""))
    for u in unmapped:
        print("unmapped      changed lines outside any Test*/Fuzz* function in %s (%d lines from line %d): "
              "helpers/fixtures, not attributable to a test" % (u["file"], u["lines"], u["first"]))


def _dump(path, base, head, title, rows, unmapped, tagged, secs, status):
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        f = open(path, "w")
    except OSError as e:
        log("ERROR cannot write --json %s: %s" % (path, e))
        return
    with f:
        json.dump({"base": base, "head": head, "title": title, "status": status, "runtime_s": round(secs, 1),
                   "tests": rows, "unmapped": unmapped, "tagged_files": tagged}, f, indent=1)
        f.write("\n")
    log("wrote %s" % path, act=True)


if __name__ == "__main__":
    sys.exit(main())
