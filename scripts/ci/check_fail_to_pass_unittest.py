#!/usr/bin/env python3
"""Unit tests for scripts/ci/check-fail-to-pass.py (FAIL-TO-PASS-1).

Builds a tiny throwaway Go module in a temp git repo with a "base" commit that
holds the bug and a "head" commit that fixes it and adds tests of every shape
the script must tell apart, then runs the script on base..head and reads its
--json output:

  red                an added test that fails without the fix
  GREEN-ON-BASE      an added test that passes without the fix (the finding)
  control-green      the same, marked `// fail-to-pass: control` (not a finding)
  GREEN-ON-BASE fuzz an added Fuzz target whose seed corpus passes on base
  changed-green      an existing test the PR only edited (informational)
  compile-fail       an added test that needs a symbol only the fix adds
  skipped            an added test that t.Skip()s
  not a security fix / test-only diff / no tests: skipped with a message
and the exit codes: 0 in report-only mode, 1 under KEYORIX_FAIL_TO_PASS_ENFORCE=1
when a finding exists, 0 under ENFORCE when there is none.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check-fail-to-pass.py")

GO_MOD = "module example.com/f2p\n\ngo 1.21\n"
A_BASE = "package a\n\n// Clamp must cap at 100; the bug: it does not.\nfunc Clamp(x int) int { return x }\n"
A_HEAD = ("package a\n\n// Clamp must cap at 100.\nfunc Clamp(x int) int {\n\tif x > 100 {\n\t\treturn 100\n\t}\n"
          "\treturn x\n}\n")
A_TEST_BASE = ('package a\n\nimport "testing"\n\nfunc TestOld(t *testing.T) {\n\tif Clamp(1) != 1 {\n\t\tt.Fatal("x")\n\t}\n}\n')
A_TEST_HEAD = '''package a

import "testing"

func TestOld(t *testing.T) {
	if Clamp(1) != 1 {
		t.Fatal("x")
	}
	if Clamp(2) != 2 {
		t.Fatal("y")
	}
}

func TestClampRed(t *testing.T) {
	if got := Clamp(500); got != 100 {
		t.Fatalf("Clamp(500)=%d", got)
	}
}

func TestClampVacuous(t *testing.T) {
	if got := Clamp(5); got != 5 {
		t.Fatalf("Clamp(5)=%d", got)
	}
}

// fail-to-pass: control
func TestClampControl(t *testing.T) {
	if got := Clamp(7); got != 7 {
		t.Fatalf("Clamp(7)=%d", got)
	}
}

func TestClampSkips(t *testing.T) {
	t.Skip("needs a database")
}

func FuzzClamp(f *testing.F) {
	f.Add(5)
	f.Fuzz(func(t *testing.T, x int) {
		if x == 5 && Clamp(x) != 5 {
			t.Fatal("seed")
		}
	})
}
'''
B_BASE = "package b\n\nfunc B() int { return 1 }\n"
B_HEAD = "package b\n\nfunc B() int { return 1 }\n\n// C is added by the fix.\nfunc C() int { return 2 }\n"
B_TEST_HEAD = 'package b\n\nimport "testing"\n\nfunc TestNeedsC(t *testing.T) {\n\tif C() != 2 {\n\t\tt.Fatal("c")\n\t}\n}\n'


def sh(cwd, *args):
    r = subprocess.run(list(args), cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("%s: %s" % (" ".join(args), r.stderr))
    return r.stdout.strip()


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


class FailToPass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("go") is None or shutil.which("git") is None:
            raise unittest.SkipTest("go or git not on PATH")
        cls.tmp = tempfile.mkdtemp(prefix="f2p-ut-")
        r = cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(r)
        sh(r, "git", "init", "-q")
        sh(r, "git", "config", "user.email", "t@example.com")
        sh(r, "git", "config", "user.name", "t")
        write(r, "go.mod", GO_MOD)
        write(r, "a/a.go", A_BASE)
        write(r, "a/a_test.go", A_TEST_BASE)
        write(r, "b/b.go", B_BASE)
        write(r, "README.md", "one\n")
        sh(r, "git", "add", "-A")
        sh(r, "git", "commit", "-qm", "base")
        cls.base = sh(r, "git", "rev-parse", "HEAD")
        write(r, "a/a.go", A_HEAD)
        write(r, "a/a_test.go", A_TEST_HEAD)
        write(r, "b/b.go", B_HEAD)
        write(r, "b/b_test.go", B_TEST_HEAD)
        sh(r, "git", "add", "-A")
        sh(r, "git", "commit", "-qm", "fix")
        cls.head = sh(r, "git", "rev-parse", "HEAD")
        # a test-only change on top of head
        write(r, "a/extra_test.go", 'package a\n\nimport "testing"\n\nfunc TestExtra(t *testing.T) { _ = Clamp(1) }\n')
        sh(r, "git", "add", "-A")
        sh(r, "git", "commit", "-qm", "tests only")
        cls.head2 = sh(r, "git", "rev-parse", "HEAD")
        # a non-test-only change (docs)
        write(r, "README.md", "two\n")
        sh(r, "git", "add", "-A")
        sh(r, "git", "commit", "-qm", "docs only")
        cls.head3 = sh(r, "git", "rev-parse", "HEAD")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_script(self, *extra, env=None):
        out_json = os.path.join(self.tmp, "out.json")
        if os.path.exists(out_json):
            os.remove(out_json)
        e = dict(os.environ, KLOG_FILE="/dev/null", TMPDIR=self.tmp)
        e.pop("KEYORIX_FAIL_TO_PASS_ENFORCE", None)
        e.update(env or {})
        r = subprocess.run([sys.executable, SCRIPT, "--repo", self.repo, "--json", out_json,
                            "--test-timeout", "120s"] + list(extra), capture_output=True, text=True, env=e)
        data = None
        if os.path.exists(out_json):
            with open(out_json) as fh:
                data = json.load(fh)
        return r, data

    def verdicts(self, data):
        return {t["test"]: t["base"] for t in data["tests"]}

    def test_every_shape_is_classified(self):
        r, d = self.run_script("--base", self.base, "--head", self.head,
                               "--title", "fix(security): close the clamp hole")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        v = self.verdicts(d)
        self.assertEqual(v["TestClampRed"], "red")
        self.assertEqual(v["TestClampVacuous"], "GREEN-ON-BASE")
        self.assertEqual(v["TestClampControl"], "control-green")
        self.assertEqual(v["TestClampSkips"], "skipped")
        self.assertEqual(v["FuzzClamp"], "GREEN-ON-BASE")
        self.assertEqual(v["TestOld"], "changed-green")
        self.assertEqual(v["TestNeedsC"], "compile-fail")
        kinds = {t["test"]: t["kind"] for t in d["tests"]}
        self.assertEqual(kinds["FuzzClamp"], "fuzz")
        self.assertIn("undefined: C", [t for t in d["tests"] if t["test"] == "TestNeedsC"][0]["detail"])
        self.assertIn("SUMMARY tests=7 red=1 green-on-base=2 changed-green=1 control-green=1 unverifiable=2", r.stdout)

    def test_head_tree_is_untouched_and_base_has_the_bug(self):
        # the fix's own test must be red ONLY because the production file was reverted
        r, d = self.run_script("--base", self.base, "--head", self.head, "--force", "--verify-head")
        heads = {t["test"]: t["head"] for t in d["tests"]}
        self.assertEqual(heads["TestClampRed"], "pass")
        self.assertEqual(heads["TestClampVacuous"], "pass")
        self.assertEqual(sh(self.repo, "git", "status", "--porcelain"), "")

    def test_report_only_exit_zero_enforce_exit_one(self):
        r, _ = self.run_script("--base", self.base, "--head", self.head, "--force",
                               env={"KEYORIX_FAIL_TO_PASS_ENFORCE": "1"})
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("mode=ENFORCE", r.stdout)

    def test_enforce_is_green_when_every_test_is_red_or_unverifiable(self):
        # TestOld-only change would be changed-green; use the fix tests but only a red one:
        # emulate with a base..head2 where the only added test file has no finding
        r, d = self.run_script("--base", self.head, "--head", self.head2, "--force",
                               env={"KEYORIX_FAIL_TO_PASS_ENFORCE": "1"})
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("TEST-ONLY", r.stdout)
        self.assertEqual(d["status"], "test-only")

    def test_not_a_security_fix_is_skipped(self):
        r, d = self.run_script("--base", self.base, "--head", self.head, "--title", "feat(core): add a thing")
        self.assertEqual(r.returncode, 0)
        self.assertIn("SKIP not a security fix", r.stdout)
        self.assertIsNone(d)

    def test_security_label_selects(self):
        r, d = self.run_script("--base", self.base, "--head", self.head, "--title", "chore: x", "--labels", "bug,security")
        self.assertIn("SUMMARY", r.stdout)

    def test_no_tests_in_diff(self):
        r, d = self.run_script("--base", self.head2, "--head", self.head3, "--force")
        self.assertEqual(r.returncode, 0)
        self.assertIn("NO-TESTS", r.stdout)

    def test_unknown_ref_is_an_error_not_a_pass(self):
        r, d = self.run_script("--base", "nosuchref", "--head", self.head, "--force")
        self.assertEqual(r.returncode, 2)
        self.assertIn("ERROR", r.stdout)

    def test_merge_base_not_tip_is_the_diff_base(self):
        # a base that moved on (here: head2) must not turn head's own change into "reverted by main"
        r, d = self.run_script("--base", self.head3, "--head", self.head, "--force")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(d["base"], self.head)  # merge-base(head3, head) == head -> empty diff
        self.assertIn("NO-TESTS", r.stdout)


class Helpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("f2p", SCRIPT)
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)

    def test_security_title_forms(self):
        m = self.m
        for t in ("fix(security): x", "fix(security)(core): x", "fix(core,security): x", "security(encryption): x",
                  "security: x", "Fix(Security): x"):
            self.assertTrue(m.is_security_fix(t, []), t)
        for t in ("feat(security): x", "docs(security): x", "test(security): x", "fix(core): x", "fix: security", ""):
            self.assertFalse(m.is_security_fix(t, []), t)
        self.assertTrue(m.is_security_fix("chore: x", ["Security"]))

    def test_test_support_paths(self):
        m = self.m
        for p in ("a/x_test.go", "a/testdata/f", "internal/testutil/h.go", "a/testdata/fuzz/FuzzX/seed"):
            self.assertTrue(m.is_test_support(p), p)
        for p in ("a/x.go", "go.mod", "scripts/ci/x.py"):
            self.assertFalse(m.is_test_support(p), p)

    def test_func_spans_and_control_marker(self):
        spans = self.m.func_spans(A_TEST_HEAD)
        names = [s[0] for s in spans]
        self.assertEqual(names, ["TestOld", "TestClampRed", "TestClampVacuous", "TestClampControl", "TestClampSkips",
                                 "FuzzClamp"])
        ctl = {s[0]: s[4] for s in spans}
        self.assertTrue(ctl["TestClampControl"])
        self.assertFalse(ctl["TestClampRed"])

    def test_duration(self):
        self.assertEqual(self.m.parse_duration("5m"), 300)
        with self.assertRaises(self.m.Fatal):
            self.m.parse_duration("5")


if __name__ == "__main__":
    unittest.main(verbosity=1)
