#!/usr/bin/env python3
"""Fail when the weights would put a sharded package's heaviest shard near its timeout (SHARD-BUDGET-1).

    python3 scripts/ci/check-shard-budget.py [--weights scripts/ci-test-weights.tsv]
            [--calibration scripts/ci/shard-calibration.tsv] [--repo DIR]

Defect class: on 2026-12-31 19:48Z a regeneration of scripts/ci-test-weights.tsv
(commit 9d073725c1) gave three server/admin fuzz targets weights measured on a
laptop (779, 288, 116 instead of 149, 63, 8). The package's total weight rose 38%
(515 -> 690 per shard over 5 shards), the shards' real wall time rose from about
1300-1450 s to 1500-1670 s, and 19 of the next 23 merge-queue failures were the
30-minute per-binary timeout. Nothing compared the layout to the timeout.

Rule: for every package in scripts/ci/shard-calibration.tsv, the repo's own
weighted_shard_assignment places the package's tests (names read with a regex
from its *_test.go files, no compile), the weights of the heaviest shard are summed
(unlisted tests weigh the `*` row), multiplied by the package's calibration
(measured wall seconds per weight second, from a CI run whose weights matched) and
compared to margin x timeout. Over = exit 1, with the shard, the predicted seconds
and the number to lower. A package without a calibration row is not checked (listed
as "not calibrated"): the file says which packages are covered.

Blind spots: the calibration is one measured ratio, not a model of the runner
(noise is about +-6 min per round, hence a 10% margin under the timeout rather than
a 1% one); a weight that is wrong for one test (too LOW) is not seen here, that is
check-weights-drift.py's job with per-test timings; a preload column is not added
(a calibrated package with a preload prints a warning); names come from a regex,
so a generated test or a build-tagged file can make the count differ by a few.

Exit 0 = every calibrated package fits (or none calibrated); 1 = a package does not
fit; 2 = unusable input (missing file, package not sharded).
"""
import argparse
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import weights_layout  # noqa: E402

NAME_RE = re.compile(r"^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(", re.M)


def test_names(repo, pkg):
    names = set()
    for f in glob.glob(os.path.join(repo, pkg, "*_test.go")):
        with open(f, encoding="utf-8", errors="replace") as fh:
            names.update(NAME_RE.findall(fh.read()))
    return sorted(names)


def read_calibration(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#") or not line.strip():
                continue
            c = line.rstrip("\n").split("\t")
            if len(c) < 4:
                raise ValueError("calibration row needs 4+ tab-separated columns: %r" % line)
            rows.append((c[0], float(c[1]), float(c[2]), float(c[3])))
    return rows


def main():
    root = weights_layout.ROOT
    ap = argparse.ArgumentParser()
    ap.add_argument("--weights", default=os.path.join(root, "scripts", "ci-test-weights.tsv"))
    ap.add_argument("--calibration", default=os.path.join(root, "scripts", "ci", "shard-calibration.tsv"))
    ap.add_argument("--repo", default=root)
    a = ap.parse_args()
    try:
        cal = read_calibration(a.calibration)
        explicit, default = weights_layout.read_weights(a.weights)
        layouts = weights_layout.sharded_packages()
    except (OSError, ValueError, RuntimeError) as e:
        print("check-shard-budget: %s" % e, file=sys.stderr)
        return 2
    bad = False
    for pkg, factor, timeout, margin in cal:
        info = layouts.get(pkg)
        if info is None:
            print("check-shard-budget: %s is in the calibration file but is not a sharded package" % pkg, file=sys.stderr)
            return 2
        names = test_names(a.repo, pkg)
        if not names:
            print("check-shard-budget: no Test/Fuzz names found under %s" % pkg, file=sys.stderr)
            return 2
        shard_of = weights_layout.assign(pkg, info["shards"], info["preload"], names, a.weights)
        w = explicit.get(pkg, {})
        dflt = default.get(pkg, 0.0)
        sums = [0.0] * info["shards"]
        for n in names:
            sums[shard_of[n] - 1] += w.get(n, dflt)
        limit = margin * timeout
        worst = max(range(len(sums)), key=lambda i: sums[i])
        pred = sums[worst] * factor
        print("%s: %d tests in %d shards, weight sums %s; heaviest shard %d = %.0f x %.2f = %.0f s, limit %.0f s (%.0f%% of %.0f s timeout)"
              % (pkg, len(names), info["shards"], " ".join("%.0f" % s for s in sums), worst + 1,
                 sums[worst], factor, pred, limit, 100 * margin, timeout))
        if info["preload"] not in ("", "-"):
            print("  warning: %s has a preload (%s) that this check does not add" % (pkg, info["preload"]))
        if pred > limit:
            bad = True
            print("  FAIL: shard %d is predicted at %.0f s, over %.0f s. Lower the weights of its heaviest tests (compare with a CI timing of "
                  "the same run: scripts/ci/check-weights-drift.py), or add a shard in scripts/ci-test-legs.sh and scripts/ci workflow legs. "
                  "Total weight that fits this shard count: %.0f per shard."
                  % (worst + 1, pred, limit, limit / factor))
    uncalibrated = sorted(set(layouts) - {c[0] for c in cal})
    for pkg in uncalibrated:
        print("not calibrated: %s (%d shards): add a row to scripts/ci/shard-calibration.tsv" % (pkg, layouts[pkg]["shards"]),
              file=sys.stderr)
    if uncalibrated:
        return 2
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
