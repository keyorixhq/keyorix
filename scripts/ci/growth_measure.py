#!/usr/bin/env python3
"""Measure package growth for the architecture-growth guard.

Run by scripts/ci/check-growth-guards.sh (check against scripts/ci/growth-ceilings.tsv) and by hand (--table) to
regenerate the baseline in docs/design/architecture-growth-baseline.md.

For every package of the root module under internal/ and server/ it reports:
  files       non-test .go files (GoFiles + CgoFiles)
  loc         lines in those files
  dependents  packages of the root module that transitively import it
              (the reverse of `go list -deps ./...`, test imports excluded)

cli/ and operator/ are separate Go modules and are not measured.
"""
import argparse
import json
import os
import subprocess
import sys

MEASURED = ("internal/", "server/")
MEASURED_EXACT = ("server",)  # server/main.go is a package too


def go_list(root):
    out = subprocess.run(
        ["go", "list", "-json=ImportPath,Dir,GoFiles,CgoFiles,Imports,Deps", "./..."],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout
    dec = json.JSONDecoder()
    pkgs, i = [], 0
    while i < len(out):
        while i < len(out) and out[i].isspace():
            i += 1
        if i >= len(out):
            break
        obj, i = dec.raw_decode(out, i)
        pkgs.append(obj)
    return pkgs


def module_path(root):
    return subprocess.run(
        ["go", "list", "-m"], cwd=root, check=True, capture_output=True, text=True,
    ).stdout.strip()


def count_lines(path):
    with open(path, "rb") as f:
        return sum(1 for _ in f)


def measure(root):
    mod = module_path(root)
    pkgs = go_list(root)
    inmod = {p["ImportPath"] for p in pkgs}
    dependents = {ip: set() for ip in inmod}
    for p in pkgs:
        for d in p.get("Deps") or []:
            if d in dependents and d != p["ImportPath"]:
                dependents[d].add(p["ImportPath"])
    rows = []
    for p in pkgs:
        rel = p["ImportPath"][len(mod) + 1:] if p["ImportPath"] != mod else "."
        if not (rel.startswith(MEASURED) or rel in MEASURED_EXACT):
            continue
        files = (p.get("GoFiles") or []) + (p.get("CgoFiles") or [])
        loc = sum(count_lines(os.path.join(p["Dir"], f)) for f in files)
        rows.append({"pkg": rel, "files": len(files), "loc": loc,
                     "dependents": len(dependents[p["ImportPath"]])})
    return rows


DEFAULT_ROW = "*default"


def fragment_dir(path):
    """growth-ceilings.tsv -> growth-ceilings.d (the one-row fragments next to it)."""
    return os.path.splitext(path)[0] + ".d"


def fragment_name(pkg):
    """Fragment file name of a package row: '/' -> '__' (same rule as scripts/ledgers/migrate-to-fragments.sh)."""
    return pkg.replace("/", "__").replace("(", "").replace(")", "").replace("*", "") + ".tsv"


def _parse_row(line, where):
    cols = line.split("\t")
    if len(cols) != 4:
        raise ValueError(f"{where}: want 4 tab-separated columns "
                         f"(package, max_files, max_dependents, reason), got {len(cols)}")
    pkg, mf, md, why = (c.strip() for c in cols)
    try:
        mf, md = int(mf), int(md)
    except ValueError:
        raise ValueError(f"{where}: max_files and max_dependents must be integers") from None
    if mf < 0 or md < 0:
        raise ValueError(f"{where}: ceilings must not be negative")
    if not why:
        raise ValueError(f"{where}: {pkg} has no reason; every ceiling needs a one-line reason")
    return pkg, (mf, md, why)


def _data_lines(path):
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#") or line.startswith("package\t"):
                continue
            yield n, line


def load_ceilings(path):
    """Read growth-ceilings.tsv PLUS growth-ceilings.d/*.tsv: {package: (max_files, max_dependents, reason)}.

    Dual-read, like docs/review-coverage.tsv: the flat file holds the *default row (and
    any row not yet moved); every fragment holds exactly one row, named after its
    package (fragment_name). Raises ValueError (one message naming file:line) on a
    malformed row, a package that appears twice (in the flat file, in a fragment, or in
    two fragments: a fragment never shadows a row), a fragment holding anything but
    one row or named wrongly, a *default row outside the flat file, a missing *default
    row or an empty reason: a ceiling without its reason is not a ceiling this guard accepts.
    """
    ceil, where_seen = {}, {}
    for n, line in _data_lines(path):
        where = f"{path}:{n}"
        pkg, val = _parse_row(line, where)
        if pkg in ceil:
            raise ValueError(f"{where}: {pkg} appears twice (also at {where_seen[pkg]})")
        ceil[pkg], where_seen[pkg] = val, where
    d = fragment_dir(path)
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            if not name.endswith(".tsv"):
                continue
            frag = os.path.join(d, name)
            rows = list(_data_lines(frag))
            if len(rows) != 1:
                raise ValueError(f"{frag}: a fragment holds exactly one row, found {len(rows)}")
            n, line = rows[0]
            where = f"{frag}:{n}"
            pkg, val = _parse_row(line, where)
            if pkg == DEFAULT_ROW:
                raise ValueError(f"{where}: the {DEFAULT_ROW} row stays in {os.path.basename(path)}, not in a fragment")
            if name != fragment_name(pkg):
                raise ValueError(f"{where}: the fragment of {pkg} must be named {fragment_name(pkg)}, not {name}")
            if pkg in ceil:
                raise ValueError(f"{where}: {pkg} appears twice (also at {where_seen[pkg]})")
            ceil[pkg], where_seen[pkg] = val, where
    if DEFAULT_ROW not in ceil:
        raise ValueError(f"{path}: no {DEFAULT_ROW} row (the ceiling for packages without a row)")
    return ceil


def check(rows, ceilings, path="scripts/ci/growth-ceilings.tsv"):
    """Return one failure message per package over its own ceiling (worst first)."""
    dmf, dmd, _ = ceilings[DEFAULT_ROW]
    fails = []
    for metric, idx, unit, col in (("files", 0, "non-test .go files", "max_files"),
                                   ("dependents", 1, "transitive dependents", "max_dependents")):
        for r in sorted(rows, key=lambda r: (-r[metric], r["pkg"])):
            have = ceilings.get(r["pkg"])
            ceiling = have[idx] if have else (dmf, dmd)[idx]
            if r[metric] > ceiling:
                over = r[metric] - ceiling
                src = "its row" if have else f"the {DEFAULT_ROW} row (no row for this package)"
                frag = os.path.join(fragment_dir(path), fragment_name(r["pkg"]))
                fails.append(
                    f"FAIL {r['pkg']}: {r[metric]} {unit}, ceiling {ceiling} from {src} "
                    f"(over by {over}, {100 * over / max(ceiling, 1):.1f}%). To raise it: "
                    f"{'edit the row of ' + r['pkg'] + ' in ' + frag + ' (or in ' + path + ' if it is still there)' if have else 'add a one-row fragment ' + frag}, "
                    f"set {col} to {r[metric]} and write "
                    f"in the reason column why it cannot be split; or split the package.")
    return fails


def stale_rows(rows, ceilings):
    """Packages with a row that no longer exist (a note, not a failure)."""
    seen = {r["pkg"] for r in rows}
    return sorted(p for p in ceilings if p != DEFAULT_ROW and p not in seen)


def check_raises(cur, base, path="scripts/ci/growth-ceilings.tsv", measured=()):
    """Ratchet: a ceiling above the one in `base` needs a new reason text.

    cur and base are the merged flat + fragment rows (load_ceilings), compared by
    package, so a row moved from the flat file into its fragment is not a change and a
    raised fragment is judged against the same package's row at the base ref.

    A package with no row in `base` is compared with base's *default row; a new
    row has no earlier reason to compare with, so only the reason's presence
    (load_ceilings) is enforced for it.

    A row deleted from `cur` makes its package fall back to cur's *default row,
    which is a raise without any reason: it fails when that default is above the
    base row, for packages in `measured`. Rows of packages no longer measured are
    left to stale_rows (a note).
    """
    fails = []
    cmf, cmd, _ = cur[DEFAULT_ROW]
    for pkg in sorted(set(measured)):
        if pkg in cur or pkg not in base:
            continue
        bmf, bmd, _ = base[pkg]
        raised = [f"{col} {old} -> {new}" for col, old, new in
                  (("max_files", bmf, cmf), ("max_dependents", bmd, cmd)) if new > old]
        if raised:
            fails.append(f"FAIL {pkg}: row removed, ceiling now the {DEFAULT_ROW} row ({', '.join(raised)}); "
                         f"keep the row (its fragment in {fragment_dir(path)}) or lower it")
    for pkg in sorted(cur):
        mf, md, why = cur[pkg]
        bmf, bmd, bwhy = base.get(pkg) or base[DEFAULT_ROW]
        raised = [f"{col} {old} -> {new}" for col, old, new in
                  (("max_files", bmf, mf), ("max_dependents", bmd, md)) if new > old]
        if raised and (pkg in base and why == bwhy):
            fails.append(f"FAIL {pkg}: ceiling raised ({', '.join(raised)}) but the reason column is "
                         f"unchanged; replace it in {os.path.join(fragment_dir(path), fragment_name(pkg))} (or {path}) with why the growth is intended")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--json", action="store_true", help="print the measurement as JSON")
    ap.add_argument("--check", action="store_true",
                    help="exit 1 and name every package over its ceiling in --ceilings")
    ap.add_argument("--ceilings", metavar="TSV", help="per-package ceilings file (scripts/ci/growth-ceilings.tsv)")
    ap.add_argument("--base-ceilings", metavar="TSV",
                    help="with --check: the ceilings file at the base ref; a raised ceiling must change its reason")
    ap.add_argument("--table", metavar="METRIC", choices=["files", "loc", "dependents"],
                    help="print a markdown table sorted by METRIC, descending")
    ap.add_argument("--top", type=int, default=0, help="with --table: only the top N rows")
    a = ap.parse_args()
    rows = measure(a.root)
    if a.check:
        if not a.ceilings:
            ap.error("--check needs --ceilings")
        try:
            ceilings = load_ceilings(a.ceilings)
            base = load_ceilings(a.base_ceilings) if a.base_ceilings else None
        except (OSError, ValueError) as e:
            print(f"growth-ceilings error: {e}", file=sys.stderr)
            sys.exit(2)
        fails = check(rows, ceilings, os.path.relpath(a.ceilings, a.root))
        if base:
            fails += check_raises(ceilings, base, os.path.relpath(a.ceilings, a.root),
                                  [r["pkg"] for r in rows])
        worst_f = max(rows, key=lambda r: r["files"])
        worst_d = max(rows, key=lambda r: r["dependents"])
        print(f"measured {len(rows)} packages under internal/ and server/; "
              f"max files {worst_f['files']} ({worst_f['pkg']}), "
              f"max dependents {worst_d['dependents']} ({worst_d['pkg']}); "
              f"{len(ceilings) - 1} ceiling rows")
        for p in stale_rows(rows, ceilings):
            print(f"NOTE {p}: has a ceiling row but is no longer measured; delete the row")
        for f in fails:
            print(f)
        sys.exit(1 if fails else 0)
    if a.json:
        json.dump(rows, sys.stdout)
        print()
        return
    if a.table:
        rows.sort(key=lambda r: (-r[a.table], r["pkg"]))
        if a.top:
            rows = rows[: a.top]
        print("| package | files | LOC | dependents |")
        print("|---|---:|---:|---:|")
        for r in rows:
            print(f"| `{r['pkg']}` | {r['files']} | {r['loc']} | {r['dependents']} |")
        return
    ap.error("one of --json or --table is required")


if __name__ == "__main__":
    main()
