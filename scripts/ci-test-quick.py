#!/usr/bin/env python3
"""scripts/ci-test-quick.py -- affected-package selection for the quick
pull_request test tier (.github/workflows/ci.yml's test-quick-root/
test-quick-cli jobs).

The 18-shard -race test-suite matrix (ci.yml) is the real correctness gate,
but it now runs only on merge_group/push/workflow_dispatch/a PR labeled
ci:full -- the merge queue guarantees it runs against the exact merge result
before anything reaches main, so a PR no longer needs to pay its ~37min
median wall-clock on every push. This script picks the minimal package set a
PR's diff can plausibly affect, so `go test -short` on just that set still
gives a PR author real feedback before the merge queue's full run.

Usage: `git diff --name-only ... | ci-test-quick.py <moddir>`, where <moddir>
is "." for the root module or "cli" for the cli/ module (its own go.mod,
excluded from go.work -- see ci.yml's `cli` job). Prints "FULL" on its own
line if a fallback trigger fires (go.mod/go.sum or .github/ changed -- the
dependency graph or the CI wiring itself might have moved; or
internal/testutil/ changed -- test helpers many packages' _test.go files
import only via test-only imports, and a graph bug there is exactly the kind
of thing this fallback exists to not depend on the graph to catch).
Otherwise prints affected package import paths, one per line: every package
containing a changed file, plus every in-repo package that depends on one of
those (`go list -json`'s Deps field is already the transitive closure of a
package's non-test imports, so membership is one check, not a graph walk;
TestImports/XTestImports are direct-only, so one extra hop through Deps of a
test-imported package catches a test file importing something that itself
transitively imports a changed package).

Sharding (CI-QUICK-SPLIT-1): `... | ci-test-quick.py <moddir> --shard I/N`
prints only shard I's slice (0 <= I < N) of the selection above, so N
matrix legs each run a part of it. The FULL fallback is expanded here to the
module's whole package list (root module: without cli/ and operator/, the
same list ci.yml ran before) and sharded too; the output then starts with a
"FULL" line, followed by the slice. A shard whose slice is empty prints
nothing (or only "FULL"). The split is a greedy bin-packing (heaviest
package first onto the lightest shard) by PACKAGE_WEIGHTS; a package not in
that table weighs DEFAULT_WEIGHT and ties are ordered by a hash of the
import path, so the layout is a pure function of the selected set: every
leg of one run computes the same layout, the shards never overlap and their
union is exactly the unsharded selection (scripts/ci/test_quick_shard_test.go
checks that on the real `go list` output). The weights affect only balance,
never which packages run. A one-line summary of the layout goes to stderr.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

FALLBACK_EXACT = {"go.mod", "go.sum", "cli/go.mod", "cli/go.sum"}
FALLBACK_PREFIXES = (".github/", "internal/testutil/")

MODULE_PREFIX = "github.com/keyorixhq/keyorix/"
# The root module's FULL list leaves out the separate cli/ and operator/
# modules, exactly like ci.yml's former `go list ./... | grep -vE ...`.
ROOT_FULL_EXCLUDE = re.compile(r"^github\.com/keyorixhq/keyorix/(cli|operator)(/|$)")

# Seconds per package under `go test -short` on a ubuntu-24.04 runner: the
# median of the three FULL-fallback test-quick-root runs 47050513764 (#5060),
# 46762424665 (#4926) and 46735638736 (#4905), packages of at least 5 s.
# Keys are import paths relative to the module. Only the balance of the
# shards depends on these numbers; regenerate them from newer FULL runs when
# one leg grows clearly slower than the others.
PACKAGE_WEIGHTS = {
    "server/authzdiff": 556,
    "scripts/ci": 444,
    "server/http": 314,
    "server": 313,
    "server/faultops": 267,
    "server/admin": 209,
    "internal/core": 167,
    "internal/dynamic": 143,
    "internal/encryption": 113,
    "server/http/handlers": 92,
    "server/grpc": 87,
    "internal/verifierflip": 64,
    "scripts/ci/guardinputs": 61,
    "internal/rotation": 57,
    "deploy": 56,
    "scripts/demo": 43,
    "server/middleware": 41,
    "server/grpc/services": 40,
    "internal/storage": 39,
    "internal/encryptionops": 36,
    "server/wirefuzz": 34,
    "server/http/handlers/httpx": 29,
    "internal/fuzzutil/hostile": 24,
    "internal/storage/store": 21,
    "scripts/e2e/sdkdiff": 16,
    "deploy/demo-lan": 15,
    "internal/core/guards": 15,
    "server/http/handlers/contracttest": 15,
    "fuzz/thirdparty/mongodb": 13,
    "scripts/ci/authzgate": 13,
    "internal/boundedworksweep": 9,
    "internal/config": 9,
    "internal/statemap": 9,
    "internal/backupfmt": 8,
    "deploy/hardening": 7,
    "fuzz/thirdparty/mysql": 7,
    "internal/docsdrift": 7,
    "internal/libconformance": 7,
    "internal/refusaldocs": 7,
    "internal/saml": 7,
    "scripts/hw": 7,
    "server/grpc/interceptors": 7,
    "internal/connect": 6,
    "internal/fuzzutil/canary": 6,
    "internal/oidcverify": 6,
    "scripts/fuzzing/depmatrix": 6,
}
# Every other package (most finish in well under a second; a package
# without test files still costs a compile).
DEFAULT_WEIGHT = 2


def needs_full_fallback(changed):
    for f in changed:
        if f in FALLBACK_EXACT or f.startswith(FALLBACK_PREFIXES):
            return True
    return False


def load_packages(moddir):
    # cli/ is its own module (own go.mod, deliberately excluded from
    # go.work's `use` directives -- see ci.yml's `cli` job). Without
    # GOWORK=off, `go list` run with cwd=cli/ still walks up and finds the
    # ROOT go.work, which doesn't list cli/ as a member, and fails outright.
    env = dict(os.environ)
    if moddir != ".":
        env["GOWORK"] = "off"
    out = subprocess.run(
        ["go", "list", "-json", "./..."],
        cwd=moddir, capture_output=True, text=True, check=True, env=env,
    ).stdout.strip()
    packages = {}
    decoder = json.JSONDecoder()
    idx = 0
    while idx < len(out):
        obj, end = decoder.raw_decode(out, idx)
        packages[obj["ImportPath"]] = obj
        idx = end
        while idx < len(out) and out[idx].isspace():
            idx += 1
    return packages


FULL = "FULL"


def select_packages(moddir, changed, packages=None):
    """Returns FULL, or the sorted list of affected import paths (maybe
    empty). packages is load_packages(moddir), loaded on demand when None."""
    if needs_full_fallback(changed):
        return FULL

    if moddir == ".":
        # Root module: cli/ and operator/ are separate Go modules with their
        # own jobs (cli, operator) and their own gating -- a change confined
        # to either can't affect the root module's package graph.
        mod_files = [f for f in changed if f.endswith(".go") and not f.startswith("cli/") and not f.startswith("operator/")]
    else:
        prefix = moddir.rstrip("/") + "/"
        mod_files = [f[len(prefix):] for f in changed if f.startswith(prefix) and f.endswith(".go")]

    if not mod_files:
        return []  # nothing in this module changed -- nothing to run

    changed_dirs = sorted({f.rsplit("/", 1)[0] if "/" in f else "." for f in mod_files})

    if packages is None:
        packages = load_packages(moddir)
    dir_to_pkg = {obj.get("Dir", ""): imp for imp, obj in packages.items()}

    changed_pkgs = set()
    for d in changed_dirs:
        abspath = os.path.abspath(os.path.join(moddir, d))
        pkg = dir_to_pkg.get(abspath)
        if pkg:
            changed_pkgs.add(pkg)

    if not changed_pkgs:
        return []

    affected = set(changed_pkgs)
    for imp, obj in packages.items():
        if imp in affected:
            continue
        deps = set(obj.get("Deps") or [])
        if deps & changed_pkgs:
            affected.add(imp)
            continue
        test_imports = set((obj.get("TestImports") or []) + (obj.get("XTestImports") or []))
        if test_imports & changed_pkgs:
            affected.add(imp)
            continue
        for q in test_imports:
            if changed_pkgs & set((packages.get(q, {}) or {}).get("Deps") or []):
                affected.add(imp)
                break

    return sorted(affected)


def full_package_list(moddir, packages):
    """The package list the FULL fallback runs for moddir."""
    pkgs = sorted(packages)
    if moddir == ".":
        pkgs = [p for p in pkgs if not ROOT_FULL_EXCLUDE.match(p)]
    return pkgs


def package_weight(imp):
    rel = imp[len(MODULE_PREFIX):] if imp.startswith(MODULE_PREFIX) else imp
    return PACKAGE_WEIGHTS.get(rel, DEFAULT_WEIGHT)


def shard_layout(pkgs, n):
    """Greedy bin-packing of pkgs onto n shards: heaviest first, each onto
    the currently lightest shard (lowest index on a tie). Equal weights are
    ordered by a hash of the import path, so the many default-weight
    packages spread over the shards instead of in name order. Returns a
    list of n sorted package lists; every package lands in exactly one."""
    def order(p):
        return (-package_weight(p), hashlib.sha256(p.encode()).hexdigest(), p)

    shards = [[] for _ in range(n)]
    loads = [0] * n
    for p in sorted(set(pkgs), key=order):
        i = min(range(n), key=lambda k: (loads[k], k))
        shards[i].append(p)
        loads[i] += package_weight(p)
    return [sorted(s) for s in shards]


def parse_shard(spec):
    m = re.fullmatch(r"(\d+)/(\d+)", spec or "")
    if not m or int(m.group(2)) < 1 or int(m.group(1)) >= int(m.group(2)):
        raise argparse.ArgumentTypeError("--shard wants I/N with 0 <= I < N, got %r" % spec)
    return int(m.group(1)), int(m.group(2))


def main():
    ap = argparse.ArgumentParser(description="Affected-package selection for the quick test tier.")
    ap.add_argument("moddir")
    ap.add_argument("--shard", type=parse_shard, help="print only shard I of N (I/N, 0-based)")
    args = ap.parse_args()
    moddir = args.moddir
    changed = [line.strip() for line in sys.stdin if line.strip()]

    if args.shard is None:
        sel = select_packages(moddir, changed)
        if sel == FULL:
            print(FULL)
            return
        for p in sel:
            print(p)
        return

    idx, n = args.shard
    sel = select_packages(moddir, changed)
    full = sel == FULL
    if full:
        sel = full_package_list(moddir, load_packages(moddir))
    layout = shard_layout(sel, n)
    weights = [sum(package_weight(p) for p in s) for s in layout]
    print(
        "ci-test-quick: shard %d/%d: %d of %d selected packages%s, weight %d s; all shards (packages/weight s): %s"
        % (idx, n, len(layout[idx]), len(sel), " (FULL fallback)" if full else "", weights[idx],
           " ".join("%d:%d/%d" % (k, len(layout[k]), weights[k]) for k in range(n))),
        file=sys.stderr,
    )
    if full:
        print(FULL)
    for p in layout[idx]:
        print(p)


if __name__ == "__main__":
    main()
