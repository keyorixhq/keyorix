"""Unit tests for the --shard selector of scripts/ci-test-quick.py (CI-QUICK-SPLIT-1).

Run by scripts/ci/test_quick_shard_test.go (or: python3 scripts/ci/test_quick_shard_unittest.py
from the repo root).

The test-quick-root job runs as N matrix legs, each `go test`-ing only its shard of the
selection. A package missing from every shard would never be tested on a PR, and one in
two shards would run twice, so the property checked here is a partition: for every
input, the shards are disjoint and their union is exactly the unsharded selection.
It is checked on real data, not on a hand-made package graph:
  * the repo's own `go list -json ./...` (the graph ci.yml sees), loaded once;
  * the FULL fallback, against the expansion ci.yml ran before the split
    (`go list ./... | grep -vE '^github\\.com/keyorixhq/keyorix/(cli|operator)(/|$)'`);
  * the changed-file lists of the last 10 merged PRs (testdata/test-quick-shard/);
  * a change in internal/storage/store, the package that gets ci.yml's 1800 s clock:
    its leg's output must carry it as an exact line (ci.yml greps with -qx).
The weights only move packages between shards, so the partition tests do not depend on
their values. The recorded p95s do decide the per-shard timeout (ShardTimeout): a package
whose p95 comes within 60% of the clock it would get turns that test red.
"""
import importlib.util
import os
import random
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
SCRIPT = os.path.join(ROOT, "scripts", "ci-test-quick.py")
DATA = os.path.join(HERE, "testdata", "test-quick-shard", "merged-prs-2026-12-03.txt")
STORE = "github.com/keyorixhq/keyorix/internal/storage/store"
OLD_FULL_EXCLUDE = re.compile(r"^github\.com/keyorixhq/keyorix/(cli|operator)(/|$)")


def load_script():
    spec = importlib.util.spec_from_file_location("ci_test_quick", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_prs(path):
    prs, cur = {}, None
    with open(path) as f:
        for line in f:
            line = line.strip()
            m = re.fullmatch(r"# PR (\d+)", line)
            if m:
                cur = int(m.group(1))
                prs[cur] = []
            elif line and not line.startswith("#"):
                prs[cur].append(line)
    return prs


def run_script(stdin, *args):
    return subprocess.run(
        [sys.executable, SCRIPT, "."] + list(args),
        cwd=ROOT, input=stdin, capture_output=True, text=True, check=True,
    )


class ShardPartition(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.chdir(ROOT)
        cls.q = load_script()
        cls.packages = cls.q.load_packages(".")
        out = subprocess.run(["go", "list", "./..."], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        cls.old_full = sorted(p for p in out.split() if not OLD_FULL_EXCLUDE.match(p))
        cls.prs = read_prs(DATA)

    def assert_partition(self, sel, label):
        for n in (1, 2, 3, 4):
            layout = self.q.shard_layout(sel, n)
            self.assertEqual(len(layout), n, label)
            flat = [p for s in layout for p in s]
            self.assertEqual(len(flat), len(set(flat)), "%s: a package is in two of %d shards" % (label, n))
            self.assertEqual(sorted(flat), sorted(sel), "%s: union of %d shards != selection" % (label, n))

    def test_full_fallback_is_the_old_expansion_and_partitions(self):
        self.assertEqual(self.q.select_packages(".", [".github/workflows/ci.yml"], self.packages), self.q.FULL)
        full = self.q.full_package_list(".", self.packages)
        self.assertEqual(full, self.old_full)
        self.assertGreater(len(full), 100)
        self.assert_partition(full, "FULL")

    def test_last_10_merged_prs_partition(self):
        self.assertEqual(len(self.prs), 10)
        seen_full = seen_affected = seen_empty = 0
        for pr, files in sorted(self.prs.items()):
            sel = self.q.select_packages(".", files, self.packages)
            if sel == self.q.FULL:
                seen_full += 1
                sel = self.q.full_package_list(".", self.packages)
            elif sel:
                seen_affected += 1
            else:
                seen_empty += 1
            self.assert_partition(sel, "PR %d" % pr)
        # The sample covers all three shapes: a FULL fallback (#5060, ci.yml), Go PRs
        # with an affected set, and docs/web/cli-only PRs with nothing to run here.
        self.assertGreaterEqual(seen_full, 1)
        self.assertGreaterEqual(seen_affected, 1)
        self.assertGreaterEqual(seen_empty, 1)

    def test_layout_does_not_depend_on_input_order(self):
        full = self.q.full_package_list(".", self.packages)
        want = self.q.shard_layout(full, 3)
        shuffled = list(full)
        random.Random(7).shuffle(shuffled)
        self.assertEqual(self.q.shard_layout(shuffled, 3), want)
        self.assertEqual(self.q.shard_layout(full + full[:5], 3), want)

    def test_cli_full_fallback_legs(self):
        union = []
        for i in range(3):
            res = run_script(".github/workflows/ci.yml\n", "--shard", "%d/3" % i)
            lines = res.stdout.split()
            self.assertEqual(lines[0], "FULL", "leg %d must say FULL first (ci.yml's 1800 s clock)" % i)
            self.assertIn("shard %d/3" % i, res.stderr)
            union += lines[1:]
        self.assertEqual(len(union), len(set(union)))
        self.assertEqual(sorted(union), self.old_full)

    def test_cli_storage_store_lands_in_exactly_one_leg(self):
        store_dir = os.path.join(ROOT, "internal", "storage", "store")
        src = sorted(f for f in os.listdir(store_dir) if f.endswith(".go") and not f.endswith("_test.go"))[0]
        changed = "internal/storage/store/%s\n" % src
        want = self.q.select_packages(".", [changed.strip()], self.packages)
        self.assertIn(STORE, want)
        legs = [run_script(changed, "--shard", "%d/3" % i).stdout.splitlines() for i in range(3)]
        self.assertEqual(sum(1 for leg in legs if STORE in leg), 1)
        union = [p for leg in legs for p in leg]
        self.assertNotIn("FULL", union)
        self.assertEqual(len(union), len(set(union)))
        self.assertEqual(sorted(union), want)

    def test_cli_nothing_affected_prints_nothing_on_every_leg(self):
        for i in range(3):
            res = run_script("docs/operator/drill-upgrade.md\n", "--shard", "%d/3" % i)
            self.assertEqual(res.stdout, "")

    def test_cli_without_shard_is_unchanged(self):
        self.assertEqual(run_script(".github/workflows/ci.yml\n").stdout, "FULL\n")
        self.assertEqual(run_script("docs/operator/drill-upgrade.md\n").stdout, "")
        out = run_script("internal/storage/store/advisory_lock_session.go\n").stdout.split()
        self.assertEqual(out, sorted(out))
        self.assertIn(STORE, out)


class ShardSpec(unittest.TestCase):
    def test_parse_shard(self):
        q = load_script()
        self.assertEqual(q.parse_shard("0/3"), (0, 3))
        self.assertEqual(q.parse_shard("2/3"), (2, 3))
        for bad in ("3/3", "1/0", "-1/3", "a/3", "1", "", None):
            with self.assertRaises(Exception, msg=bad):
                q.parse_shard(bad)

    def test_empty_selection(self):
        q = load_script()
        self.assertEqual(q.shard_layout([], 3), [[], [], []])


class ShardTimeout(unittest.TestCase):
    """The per-shard `go test -timeout` the script prints (--print-timeout)."""

    @classmethod
    def setUpClass(cls):
        cls.q = load_script()
        cls.pre = cls.q.MODULE_PREFIX

    def test_bounds_and_unknown_package(self):
        q = self.q
        self.assertEqual(q.shard_timeout([]), q.MIN_TIMEOUT)
        self.assertEqual(q.shard_timeout([self.pre + "no/such/package"]), q.MIN_TIMEOUT)
        self.assertEqual(q.MIN_TIMEOUT, 480)
        self.assertEqual(q.MAX_TIMEOUT, 1800)
        # a fast package never gets less than today's 480 s
        self.assertEqual(q.shard_timeout([self.pre + "internal/privateca"]), 480)
        # the slowest package of the shard decides: >= 2x its recorded p95
        slow = self.pre + "internal/core"
        self.assertGreaterEqual(q.shard_timeout([slow, self.pre + "internal/privateca"]), 2 * q.package_p95(slow))
        self.assertEqual(q.shard_timeout([slow]), q.shard_timeout([slow, self.pre + "internal/privateca"]))

    def test_cap(self):
        q = self.q
        saved = dict(q.PACKAGE_TIMES)
        try:
            q.PACKAGE_TIMES["internal/core"] = (900, 1500)
            self.assertEqual(q.shard_timeout([self.pre + "internal/core"]), q.MAX_TIMEOUT)
        finally:
            q.PACKAGE_TIMES.clear()
            q.PACKAGE_TIMES.update(saved)

    def test_recorded_p95_stays_within_60_percent_of_the_timeout(self):
        # A package whose recorded p95 is within 60% of the clock it would get
        # is one slow runner away from being killed again (the failure this
        # replaces: 8m0s clocks on internal/core and server/http). With
        # TIMEOUT_FACTOR 2 this only trips when the 1800 s cap binds, i.e. a
        # package outgrew the largest clock: split it or guard its heavy tests.
        q = self.q
        for rel, (median, p95) in sorted(q.PACKAGE_TIMES.items()):
            self.assertLessEqual(median, p95, rel)
            timeout = q.shard_timeout([q.MODULE_PREFIX + rel])
            self.assertLess(p95, 0.6 * timeout,
                            "%s: recorded p95 %ds is within 60%% of its %ds clock" % (rel, p95, timeout))

    def test_cli_print_timeout_matches_the_shard(self):
        for i in range(3):
            res = run_script(".github/workflows/ci.yml\n", "--shard", "%d/3" % i, "--print-timeout")
            self.assertRegex(res.stdout, r"^\d+s\n$")
            self.assertEqual(res.stdout.strip(), "%ds" % self.layout_timeout(i))
        res = run_script("docs/operator/drill-upgrade.md\n", "--shard", "0/3", "--print-timeout")
        self.assertEqual(res.stdout, "480s\n")

    def layout_timeout(self, i):
        packages = self.q.load_packages(".")
        full = self.q.full_package_list(".", packages)
        return self.q.shard_timeout(self.q.shard_layout(full, 3)[i])

    def test_timings_from_logs_reads_ok_and_fail_lines(self):
        import tempfile
        log = (
            "test-quick-root (1)\tstep\t2026-12-18T21:03:15.1Z ok  \tgithub.com/keyorixhq/keyorix/internal/core\t300.0s\n"
            "test-quick-root (1)\tstep\t2026-12-18T21:04:15.1Z FAIL\tgithub.com/keyorixhq/keyorix/internal/core\t480.0s\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
            f.write(log)
            f.flush()
            res = subprocess.run([sys.executable, SCRIPT, "--timings-from-logs", f.name],
                                 capture_output=True, text=True, check=True)
        self.assertIn('"internal/core": (480, 480),  # n=2', res.stdout)


if __name__ == "__main__":
    unittest.main()
