#!/usr/bin/env python3
"""Report-only detector for the "stale old value" defect class (STALE-VALUES-1).

    python3 scripts/ci/stale-values.py --base origin/main --head HEAD [--repo DIR]
                                       [--max-hits-per-number 40] [--fail-on-hits]

Defect class: a PR bumps a constant, limit or ceiling (a changed line where only
a number differs) and leaves the OLD number in a doc, comment or ledger the PR
did not touch. PR #5466 raised the growth ceilings 260/44 to 285/58 in
scripts/ci/check-growth-guards.sh while INV-CORE-package-file-ceiling.md and
docs/ARCHITECTURE.md still said 260/44; only a reviewer saw it.

Method (a heuristic, tuned for few false positives, not for completeness):

  1. diff the merge base of BASE and HEAD against HEAD with -U0 and pair each
     removed line with an added line of the same hunk that is identical once
     every number of 2+ digits is blanked and whose numbers differ;
  2. for every number that was removed and not re-added on that line, grep the
     HEAD tree (git grep -w) in *.md *.go *.sh *.tsv *.yaml *.yml, skipping the
     files the PR changed, changelog.d, CHANGELOG.md and docs/adr*;
  3. keep a match only when its line shares at least two words of 4+ letters
     with the changed line: that is what separates "the file-count ceiling 260"
     from an unrelated "260" elsewhere.

Output is a Markdown list meant to be pasted as a PR comment (stdout). Progress,
skips and errors go to stderr. Exit 0 whatever the findings (report-only);
--fail-on-hits makes hits exit 1 for the day this is promoted to blocking.
Exit 2 is a tool failure (bad ref, git missing): it is never a finding.

What it does not do: a PR with no numeric bump yields nothing (expected); a stale
copy that shares fewer than two words with the changed line is missed; a number
of one digit is ignored; a copy in a file the PR touched is not inspected (the
author is looking at that file); more than --max-hits-per-number candidates for one
number are not listed (the report says how many were left out).
"""
import argparse
import re
import subprocess
import sys

NUM = re.compile(r"\b\d{2,}\b")
WORD = re.compile(r"[A-Za-z_]{4,}")
GLOBS = ["*.md", "*.go", "*.sh", "*.tsv", "*.yaml", "*.yml"]
EXCLUDES = [":(exclude)changelog.d", ":(exclude)CHANGELOG.md", ":(exclude)docs/adr*"]
MIN_SHARED = 2


def log(msg):
    print(f"stale-values: {msg}", file=sys.stderr)


class GitError(Exception):
    pass


def git(repo, *args):
    try:
        p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, errors="replace", timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise GitError(f"git {' '.join(args[:2])}: {e}")
    if p.returncode not in (0, 1):  # git grep exits 1 for "no match"
        raise GitError(f"git {' '.join(args[:3])}: exit {p.returncode}: {p.stderr.strip()[:200]}")
    return p.stdout


def numeric_pairs(diff):
    """Yield (file, removed_line, added_line) where the two differ only in numbers."""
    res, f, rem, add = [], None, [], []
    in_header = True  # between "diff --git" and the first "@@" of a file, ---/+++ are headers

    def flush():
        for r in rem:
            skeleton = NUM.sub("N", r)
            for a in add:
                if NUM.sub("N", a) == skeleton and NUM.findall(r) != NUM.findall(a):
                    res.append((f, r, a))
                    break

    for line in diff.splitlines():
        if line.startswith("diff --git "):
            flush()
            rem, add = [], []
            in_header = True
        elif in_header:
            if line.startswith("+++ "):
                f = line[6:] if line.startswith("+++ b/") else line[4:]
            elif line.startswith("@@"):
                in_header = False
        elif line.startswith("@@"):
            flush()
            rem, add = [], []
        elif line.startswith("-"):
            rem.append(line[1:])
        elif line.startswith("+"):
            add.append(line[1:])
    flush()
    return res


def find_stale(repo, base, head, max_hits):
    """Return (pairs, hits, dropped). hit = (path, lineno, old_number, shared_words, changed_file, changed_line);
    dropped maps a number to how many candidates the per-number cap left out."""
    head_sha = git(repo, "rev-parse", "--verify", head + "^{commit}").strip()
    base_sha = git(repo, "rev-parse", "--verify", base + "^{commit}").strip()
    mb = git(repo, "merge-base", base_sha, head_sha).strip() or base_sha
    log(f"merge base {mb[:9]}, head {head_sha[:9]}")
    diff = git(repo, "diff", "-U0", "--no-color", mb, head_sha, "--", ".", *EXCLUDES)
    touched = set(git(repo, "diff", "--name-only", mb, head_sha).split("\n"))
    pairs = numeric_pairs(diff)
    log(f"{len(pairs)} changed line(s) where only a number differs; {len(touched) - 1} file(s) touched")
    line_re = re.compile(r"^" + head_sha + r":([^:]+):(\d+):(.*)$")
    grepped = {}  # number -> parsed (path, lineno, text) matches, one git grep per number
    hits = {}
    for f, rem, add in pairs:
        old_numbers = sorted(set(NUM.findall(rem)) - set(NUM.findall(add)))
        words = {w.lower() for w in WORD.findall(rem)}
        for n in old_numbers:
            if n not in grepped:
                out = git(repo, "grep", "-n", "-w", "-I", "-e", n, head_sha, "--", *GLOBS, *EXCLUDES)
                grepped[n] = [(mm.group(1), int(mm.group(2)), mm.group(3))
                              for mm in map(line_re.match, out.splitlines()) if mm]
            for path, ln, text in grepped[n]:
                if path in touched:
                    continue
                shared = words & {w.lower() for w in WORD.findall(text)}
                if len(shared) >= MIN_SHARED:
                    hits[(path, ln, n)] = (sorted(shared), f, add.strip())
    # The cap applies to KEPT hits (after the touched-file and shared-word filters), so a
    # number that appears everywhere cannot hide a real copy behind coincidences.
    kept, dropped, per_number = {}, {}, {}
    for (path, ln, n), v in sorted(hits.items()):
        if per_number.get(n, 0) >= max_hits:
            dropped[n] = dropped.get(n, 0) + 1
            continue
        per_number[n] = per_number.get(n, 0) + 1
        kept[(path, ln, n)] = v
    for n, c in sorted(dropped.items()):
        log(f"number {n}: {c} further candidate(s) not listed (cap {max_hits} per number)")
    return pairs, [(p, ln, n, *v) for (p, ln, n), v in sorted(kept.items())], dropped


def md_safe(text):
    """PR-controlled text goes into a Markdown comment: no backticks, no @mentions."""
    return text.replace("`", "'").replace("@", "(at)")


def render(pairs, hits, dropped=None):
    dropped = dropped or {}
    if not hits:
        return (f"stale-values: no stale copy of a changed number found ({len(pairs)} numeric change(s) examined).\n")
    out = [f"### stale-values: {len(hits)} line(s) may still state a number this PR changed", ""]
    for path, ln, n, shared, cf, cl in hits:
        out.append(f"- `{path}:{ln}` still has `{n}` (shares: {', '.join(shared)}); changed in `{cf}`: `{md_safe(cl[:100])}`")
    for n, c in sorted(dropped.items()):
        out.append(f"- {c} further candidate(s) for `{n}` not listed (per-number cap; raise --max-hits-per-number to see them)")
    out += ["", "Update the copy, or replace it with a pointer to the single source. "
            "Report-only heuristic: a hit that is a coincidence can be ignored.", ""]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", required=True, help="base ref (the merge base with HEAD is used)")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--max-hits-per-number", type=int, default=40,
                    help="list at most this many candidates per number (counted after filtering)")
    ap.add_argument("--fail-on-hits", action="store_true", help="exit 1 when anything is reported (not used while report-only)")
    a = ap.parse_args(argv)
    try:
        pairs, hits, dropped = find_stale(a.repo, a.base, a.head, a.max_hits_per_number)
    except GitError as e:
        log(f"ERROR: {e}; this is a tool failure, not a finding")
        return 2
    sys.stdout.write(render(pairs, hits, dropped))
    log(f"done: {len(hits)} candidate(s)")
    return 1 if (hits and a.fail_on_hits) else 0


if __name__ == "__main__":
    sys.exit(main())
