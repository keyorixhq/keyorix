#!/usr/bin/env python3
"""Unit tests of stress-changed-tests.py (STRESS-CHANGED-1): throwaway git repo per case."""
import importlib.util
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("stress", os.path.join(HERE, "stress-changed-tests.py"))
stress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stress)

OLD = """package p

import "testing"

func TestA(t *testing.T) {
\tt.Log("a")
}

func TestB(t *testing.T) {
\tt.Log("b")
}
"""


def git(d, *a):
    subprocess.run(["git", "-C", d] + list(a), check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t"))


class T(unittest.TestCase):
    def repo(self):
        d = tempfile.mkdtemp()
        git(d, "init", "-q", "-b", "main")
        os.makedirs(os.path.join(d, "p"))
        with open(os.path.join(d, "p", "a_test.go"), "w") as f:
            f.write(OLD)
        git(d, "add", "-A")
        git(d, "commit", "-qm", "base")
        git(d, "checkout", "-qb", "pr")
        return d

    def commit(self, d):
        git(d, "add", "-A")
        git(d, "commit", "-qm", "pr")

    def test_edit_selects_only_touched_function(self):
        d = self.repo()
        with open(os.path.join(d, "p", "a_test.go"), "w") as f:
            f.write(OLD.replace('t.Log("b")', 't.Log("b2")'))
        self.commit(d)
        self.assertEqual(stress.select(d, "main", "HEAD"), {"p": ["TestB"]})

    def test_new_file_selects_all(self):
        d = self.repo()
        with open(os.path.join(d, "p", "b_test.go"), "w") as f:
            f.write(OLD.replace("TestA", "TestC").replace("TestB", "FuzzD"))
        self.commit(d)
        self.assertEqual(stress.select(d, "main", "HEAD"), {"p": ["FuzzD", "TestC"]})

    def test_non_test_change_selects_nothing(self):
        d = self.repo()
        with open(os.path.join(d, "p", "x.go"), "w") as f:
            f.write("package p\n")
        self.commit(d)
        self.assertEqual(stress.select(d, "main", "HEAD"), {})

    def test_command(self):
        c = stress.command("p", ["TestA", "TestB"], 5, "1,2", "10m", True)
        self.assertEqual(c[-2:], ["-race", "./p"])
        self.assertIn("^(TestA|TestB)$", c)


if __name__ == "__main__":
    unittest.main()
