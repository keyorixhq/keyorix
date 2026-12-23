"""Unit tests for scripts/ci/stale-values.py (STALE-VALUES-1, report-only).

Run by scripts/ci/stale_values_test.go (or: python3 -m unittest
scripts/ci/stale_values_unittest.py from the repo root).

Each case builds a throwaway git repo that models PR #5466: a script constant
is bumped (260 -> 285) and a doc somewhere else states the same number.
  stale copy       -> must be flagged (red proof of the defect class);
  all copies fixed -> must not be flagged (green);
  coincidence      -> a 260 in an unrelated doc must not be flagged.
The remaining cases pin the exclusions and the tool-failure exit code.
"""
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("stale_values", os.path.join(HERE, "stale-values.py"))
sv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sv)

SCRIPT_OLD = '# ceiling 260 = files per package\nMAX_FILES="${GROWTH_MAX_FILES:-260}"\n'
SCRIPT_NEW = '# ceiling 285 = files per package\nMAX_FILES="${GROWTH_MAX_FILES:-285}"\n'
DOC_STALE = "The growth guard fails a package with more than 260 non-test files per package.\n"
DOC_FIXED = "The growth guard fails a package with more than 285 non-test files per package.\n"
DOC_COINCIDENCE = "The soak run keeps 260 sessions open while the cache warms.\n"


class Repo:
    def __init__(self, files):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        self.write(files)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")

    def git(self, *args):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}  # ignore gpgsign, hooks
        subprocess.run(["git", "-C", self.dir, *args], check=True, capture_output=True, env=env)

    def write(self, files):
        for rel, text in files.items():
            p = os.path.join(self.dir, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(text)

    def commit(self, files, branch="pr"):
        self.git("checkout", "-q", "-B", branch, "main")
        self.write(files)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")

    def run(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = sv.main(["--base", "main", "--head", "pr", "--repo", self.dir, *extra])
        return code, out.getvalue(), err.getvalue()

    def close(self):
        self.tmp.cleanup()


class Detector(unittest.TestCase):
    def repo(self, files):
        r = Repo(files)
        self.addCleanup(r.close)
        return r

    def test_ceiling_bump_leaves_stale_copy_is_flagged(self):
        r = self.repo({"scripts/guard.sh": SCRIPT_OLD, "docs/ARCH.md": DOC_STALE})
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        code, out, _ = r.run()
        self.assertEqual(code, 0, "report-only: findings never fail the run")
        self.assertIn("docs/ARCH.md:1", out)
        self.assertIn("`260`", out)

    def test_same_bump_with_every_copy_updated_is_not_flagged(self):
        r = self.repo({"scripts/guard.sh": SCRIPT_OLD, "docs/ARCH.md": DOC_STALE})
        r.commit({"scripts/guard.sh": SCRIPT_NEW, "docs/ARCH.md": DOC_FIXED})
        code, out, _ = r.run()
        self.assertEqual(code, 0)
        self.assertNotIn("docs/ARCH.md", out)
        self.assertIn("no stale copy", out)

    def test_coincidental_number_in_unrelated_doc_is_not_flagged(self):
        r = self.repo({"scripts/guard.sh": SCRIPT_OLD, "docs/SOAK.md": DOC_COINCIDENCE})
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        _, out, _ = r.run()
        self.assertNotIn("docs/SOAK.md", out)
        self.assertIn("no stale copy", out)

    def test_stale_copy_in_a_touched_file_is_left_to_the_author(self):
        r = self.repo({"scripts/guard.sh": SCRIPT_OLD + DOC_STALE})
        r.commit({"scripts/guard.sh": SCRIPT_NEW + DOC_STALE})
        _, out, _ = r.run()
        self.assertIn("no stale copy", out)

    def test_excluded_paths_are_not_searched(self):
        r = self.repo({
            "scripts/guard.sh": SCRIPT_OLD,
            "changelog.d/x.md": DOC_STALE,
            "CHANGELOG.md": DOC_STALE,
            "docs/adr/ADR-001.md": DOC_STALE,
            "docs/adr-notes.md": DOC_STALE,
        })
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        _, out, _ = r.run()
        self.assertIn("no stale copy", out)

    def test_change_that_is_not_number_only_yields_nothing(self):
        r = self.repo({"scripts/guard.sh": SCRIPT_OLD, "docs/ARCH.md": DOC_STALE})
        r.commit({"scripts/guard.sh": "# the ceiling moved to the baseline file\n"})
        _, out, err = r.run()
        self.assertIn("no stale copy", out)
        self.assertIn("0 changed line(s)", err)

    def test_fail_on_hits_exits_one_only_with_hits(self):
        r = self.repo({"scripts/guard.sh": SCRIPT_OLD, "docs/ARCH.md": DOC_STALE})
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        self.assertEqual(r.run("--fail-on-hits")[0], 1)
        r.commit({"scripts/guard.sh": SCRIPT_NEW, "docs/ARCH.md": DOC_FIXED}, branch="pr")
        self.assertEqual(r.run("--fail-on-hits")[0], 0)

    def test_bad_ref_is_a_tool_failure_not_a_finding(self):
        r = self.repo({"scripts/guard.sh": SCRIPT_OLD})
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = sv.main(["--base", "no-such-ref", "--head", "pr", "--repo", r.dir])
        self.assertEqual(code, 2)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("tool failure", err.getvalue())

    def test_stale_copy_after_many_coincidences_is_still_flagged(self):
        files = {"scripts/guard.sh": SCRIPT_OLD, "zz/ARCH.md": DOC_STALE}
        for i in range(41):
            files[f"docs/d{i:02d}.md"] = DOC_COINCIDENCE
        r = self.repo(files)
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        _, out, _ = r.run()
        self.assertIn("zz/ARCH.md:1", out)

    def test_hit_cap_counts_kept_hits_and_is_reported_on_stdout(self):
        files = {"scripts/guard.sh": SCRIPT_OLD}
        for i in range(5):
            files[f"docs/d{i}.md"] = DOC_STALE
        r = self.repo(files)
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        _, out, err = r.run("--max-hits-per-number", "2")
        self.assertEqual(out.count("still has `260`"), 2)
        self.assertIn("3 further candidate(s) for `260` not listed", out)
        self.assertIn("3 further candidate(s)", err)

    def test_matches_that_are_filtered_out_do_not_use_the_cap(self):
        files = {"scripts/guard.sh": SCRIPT_OLD}
        for i in range(5):
            files[f"docs/d{i}.md"] = DOC_COINCIDENCE
        r = self.repo(files)
        r.commit({"scripts/guard.sh": SCRIPT_NEW})
        _, out, _ = r.run("--max-hits-per-number", "2")
        self.assertIn("no stale copy", out)
        self.assertNotIn("not listed", out)

    def test_report_text_cannot_ping_or_break_markdown(self):
        line = "# ceiling %d = files per package `x` @someone\n"
        r = self.repo({"scripts/guard.sh": line % 260, "docs/ARCH.md": DOC_STALE})
        r.commit({"scripts/guard.sh": line % 285})
        _, out, _ = r.run()
        self.assertIn("docs/ARCH.md:1", out)
        self.assertNotIn("@someone", out)
        self.assertNotIn("`x`", out)


class NumericPairs(unittest.TestCase):
    def test_removed_line_starting_with_dashes_is_content(self):
        diff = "diff --git a/a.sql b/a.sql\n--- a/a.sql\n+++ b/a.sql\n@@ -1 +1 @@\n--- max 30 conns\n+-- max 40 conns\n"
        self.assertEqual(sv.numeric_pairs(diff), [("a.sql", "-- max 30 conns", "-- max 40 conns")])

    def test_added_line_starting_with_pluses_is_content(self):
        diff = "diff --git a/a.md b/a.md\n--- a/a.md\n+++ b/a.md\n@@ -1 +1 @@\n-++ limit 30\n+++ limit 40\n"
        self.assertEqual(sv.numeric_pairs(diff), [("a.md", "++ limit 30", "++ limit 40")])

    def test_pairs_only_number_differences(self):
        diff = (
            "+++ b/a.sh\n@@ -1,2 +1,2 @@\n"
            "-limit 260 files\n-other 5 line\n+limit 285 files\n+changed words 5\n"
        )
        self.assertEqual(sv.numeric_pairs(diff), [("a.sh", "limit 260 files", "limit 285 files")])

    def test_single_digit_numbers_are_ignored(self):
        self.assertEqual(sv.numeric_pairs("+++ b/a.sh\n@@ -1 +1 @@\n-retry 3 times\n+retry 4 times\n"), [])


if __name__ == "__main__":
    unittest.main()
