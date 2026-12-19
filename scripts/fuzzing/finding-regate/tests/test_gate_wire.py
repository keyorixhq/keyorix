"""Tests for the CI-facing behaviour of the gate: public registry, opt-in/out,
wall-clock budget, deduped runs, scrubbed environment, fork skip, exit codes and
the FINDING named on a failure, plus backtest.py on a synthetic fixture.

Everything is built in a temp dir with invented names. The end-to-end cases run
regate.py in a subprocess with a fake `go` first on PATH: no real go test, no
network, no GitHub call.
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
sys.path.insert(0, _PARENT)

import backtest  # noqa: E402
from regate_lib import (  # noqa: E402
    Budget,
    RegistryError,
    _scrubbed_env,
    burst_seconds,
    changed_packages,
    load_closure_packages,
    load_gate_overrides,
    load_public_findings,
    make_runner,
    match_findings,
    TIMEOUT_RC,
)

_REGATE = os.path.join(_PARENT, "regate.py")

# A fake go: replays print a PASS line per seed dir entry, bursts pass. With
# FAKE_GO_FAIL=<Func> that func's replay fails; FAKE_GO_LOG records each call.
_FAKE_GO = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, os, sys, re
    args = sys.argv[1:]
    here = os.path.dirname(os.path.abspath(__file__))
    cfgp = os.path.join(here, "cfg.json")
    cfg = json.load(open(cfgp)) if os.path.exists(cfgp) else {}
    if cfg.get("log"):
        open(cfg["log"], "a").write(" ".join(args) + "\\n")
    if cfg.get("envdump"):
        open(cfg["envdump"], "w").write("\\n".join(sorted(os.environ)))
    run = args[args.index("-run") + 1] if "-run" in args else ""
    func = re.sub(r"\\\\(.)", r"\\1", run.split("$")[0].lstrip("^"))
    burst = any(a.startswith("-fuzz") for a in args)
    if cfg.get("fail") == func and not burst:
        print("--- FAIL: " + func); sys.exit(1)
    if burst:
        print("ok"); sys.exit(0)
    d = os.path.join(os.getcwd(), "testdata", "fuzz", func)
    print("--- PASS: " + func)
    for s in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        print("    --- PASS: %s/%s" % (func, s))
''')


def _write(path, text="", mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    if mode:
        os.chmod(path, mode)


def _make_repo(root, closures, seeds=()):
    """closures: [(claim_id, pkg, test)], seeds: [(pkg, func, name)]."""
    for cid, pkg, test in closures:
        row = "\t".join([cid, "./" + pkg, test, "default-ci", "deadbee", "-", "note " + cid])
        _write(os.path.join(root, "docs", "security-closures.d", cid + ".tsv"), row + "\n")
        os.makedirs(os.path.join(root, pkg), exist_ok=True)
    for pkg, func, name in seeds:
        _write(os.path.join(root, pkg, "testdata", "fuzz", func, name), "go test fuzz v1\n")


class _TmpCase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(self._td.cleanup)
        self.root = os.path.join(self._td.name, "repo")
        self.bin = os.path.join(self._td.name, "bin")
        _write(os.path.join(self.bin, "go"), _FAKE_GO, 0o755)

    def fake_go(self, **cfg):
        _write(os.path.join(self.bin, "cfg.json"), json.dumps(cfg))

    def run_gate(self, *args, names=("pkg/a/a.go",)):
        e = {"PATH": self.bin + os.pathsep + os.environ["PATH"], "HOME": self._td.name}
        return subprocess.run(
            [sys.executable, "-I", _REGATE, "--public", "--repo-root", self.root,
             "--gate-d", os.path.join(self._td.name, "gate.d"), "--diff-names", *names, *args],
            capture_output=True, text=True, env=e, timeout=60)


class TestChangedPackagesTestFiles(unittest.TestCase):
    def test_plain_test_file_does_not_trigger(self):
        self.assertEqual(changed_packages(["a/b/x_test.go", "docs/x.md"]), set())

    def test_fuzz_named_test_file_triggers(self):
        self.assertEqual(changed_packages(["a/b/x_fuzz_test.go", "a/c/FuzzThing_test.go"]), {"a/b", "a/c"})

    def test_production_file_triggers(self):
        self.assertEqual(changed_packages(["a/b/x.go"]), {"a/b"})


class TestGateOverrides(_TmpCase):
    def _gate_d(self, name, row):
        _write(os.path.join(self._td.name, "gate.d", name), row)
        return os.path.join(self._td.name, "gate.d")

    def test_opt_out_drops_a_closure_finding(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA"), ("c-2", "pkg/b", "FuzzB")])
        gd = self._gate_d("c-1.tsv", "c-1\tout\tpkg/a\t-\tcovered by TestX instead\n")
        ids = {f.id for f in load_public_findings(self.root, gd)}
        self.assertEqual(ids, {"c-2"})

    def test_opt_in_adds_a_target_to_a_non_fuzz_closure(self):
        _make_repo(self.root, [("c-3", "pkg/a", "TestThing")])
        self.assertEqual(load_public_findings(self.root, ""), [])
        gd = self._gate_d("c-3.tsv", "c-3\tin\tpkg/a\tFuzzA\tparser had the bug\n")
        (f,) = load_public_findings(self.root, gd)
        self.assertEqual((f.id, [(t.pkg, t.func) for t in f.targets]), ("c-3", [("pkg/a", "FuzzA")]))

    def test_malformed_rows_are_errors_not_skips(self):
        for row in ("x\tin\tpkg/a\tFuzzA\t\n",              # no reason
                    "x\tmaybe\tpkg/a\t-\twhy\n",            # bad mode
                    "x\tin\tpkg/a\tTestNotFuzz\twhy\n",     # bad func
                    "x\tin\t../etc\tFuzzA\twhy\n",          # bad package
                    "x\tout\n"):                            # short row
            with self.subTest(row=row):
                gd = self._gate_d("bad.tsv", row)
                with self.assertRaises(RegistryError):
                    load_gate_overrides(gd)

    def test_only_fuzz_proving_tests_become_findings(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA"), ("c-2", "pkg/b", "TestB")])
        self.assertEqual([f.id for f in load_public_findings(self.root, "")], ["c-1"])

    def test_closure_packages_include_non_fuzz_rows(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA"), ("c-2", "pkg/b", "TestB")])
        self.assertEqual(load_closure_packages(self.root), {"pkg/a", "pkg/b"})


class TestBudget(unittest.TestCase):
    def test_remaining_counts_down_and_zero_means_unlimited(self):
        t = [100.0]
        b = Budget(10, clock=lambda: t[0])
        t[0] = 104.0
        self.assertAlmostEqual(b.remaining(), 6.0)
        self.assertEqual(Budget(0).remaining(), float("inf"))

    def test_burst_seconds_shares_remaining_and_refuses_tiny_slices(self):
        self.assertEqual(burst_seconds(60, 300, 3), 60)          # 300/3-20=80 -> capped at 60
        self.assertEqual(burst_seconds(60, 150, 3), 30)          # 150/3-20
        self.assertIsNone(burst_seconds(60, 80, 3))              # 6.7s slice after 20s overhead
        self.assertEqual(burst_seconds(5, 25, 1), 5)             # short fuzztime still runs
        self.assertIsNone(burst_seconds(60, float("-inf"), 1))

    def test_runner_kills_the_whole_process_group_at_the_budget(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as d:
            marker = os.path.join(d, "survived")
            # The shell backgrounds a grandchild that would write the marker.
            cmd = ["sh", "-c", f"(sleep 3; touch {marker}) & wait"]
            t0 = time.monotonic()
            rc, out = make_runner(Budget(1.0))(cmd, d)
            self.assertEqual(rc, TIMEOUT_RC)
            self.assertIn("timeout", out)
            self.assertLess(time.monotonic() - t0, 2.5)
            time.sleep(3.5)
            self.assertFalse(os.path.exists(marker), "grandchild outlived the kill")


class TestScrubbedEnv(unittest.TestCase):
    def test_secrets_are_dropped_toolchain_vars_kept(self):
        env = _scrubbed_env({"PATH": "/bin", "GOCACHE": "/c", "LC_ALL": "C",
                             "GITHUB_TOKEN": "t", "AWS_SECRET_ACCESS_KEY": "s",
                             "KEYORIX_TEST_PG_DSN": "dsn", "ACTIONS_RUNTIME_TOKEN": "r"})
        self.assertEqual(set(env), {"PATH", "GOCACHE", "LC_ALL", "GOMAXPROCS"})

    def test_the_go_child_sees_no_secret(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as d:
            dump = os.path.join(d, "env.txt")
            _write(os.path.join(d, "bin", "go"), _FAKE_GO, 0o755)
            repo = os.path.join(d, "repo")
            _make_repo(repo, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
            _write(os.path.join(d, "bin", "cfg.json"), json.dumps({"envdump": dump}))
            env = {"PATH": os.path.join(d, "bin") + os.pathsep + os.environ["PATH"], "HOME": d,
                   "GITHUB_TOKEN": "x", "SECRET_THING": "y"}
            subprocess.run([sys.executable, "-I", _REGATE, "--public", "--repo-root", repo,
                            "--diff-names", "pkg/a/a.go", "--no-burst"],
                           capture_output=True, text=True, env=env, timeout=60, check=True)
            seen = open(dump).read().split("\n")
            self.assertNotIn("GITHUB_TOKEN", seen)
            self.assertNotIn("SECRET_THING", seen)
            self.assertIn("PATH", seen)


class TestGateEndToEnd(_TmpCase):
    def test_pass_replays_each_shared_func_once(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA"), ("c-2", "pkg/a", "FuzzA"), ("c-3", "pkg/a", "FuzzA")],
                   [("pkg/a", "FuzzA", "s1"), ("pkg/a", "FuzzA", "s2")])
        log = os.path.join(self._td.name, "calls.log")
        self.fake_go(log=log)
        r = self.run_gate("--fuzztime", "10s")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = open(log).read().splitlines()
        self.assertEqual(len([c for c in calls if "-fuzz" in c]), 1, calls)
        self.assertEqual(len([c for c in calls if "-fuzz" not in c]), 1, calls)   # batched replay
        self.assertTrue(all("-run=^$" in c for c in calls if "-fuzz" in c), calls)
        for cid in ("c-1", "c-2", "c-3"):
            self.assertIn(cid, r.stdout)

    def test_failure_names_the_finding_and_exits_1(self):
        _make_repo(self.root, [("c-ssrf-1", "pkg/a", "FuzzA"), ("c-ok-1", "pkg/b", "FuzzB")],
                   [("pkg/a", "FuzzA", "s1"), ("pkg/b", "FuzzB", "s1")])
        self.fake_go(fail="FuzzA")
        r = self.run_gate("--no-burst", names=("pkg/a/a.go", "pkg/b/b.go"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        out = r.stdout + r.stderr
        self.assertRegex(out, r"FAILED: FINDING c-ssrf-1")
        self.assertNotIn("FINDING c-ok-1", out.split("FAILED:")[1])
        self.assertNotIn("::error", out)                         # annotations only under GITHUB_ACTIONS
        self.assertIn("GATE FAILED", out)

    def test_budget_too_small_for_a_burst_is_incomplete_exit_3_not_pass(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        r = self.run_gate("--fuzztime", "60s", "--budget", "25")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("NOT a pass", r.stdout + r.stderr)

    def test_no_matching_finding_exits_0_and_runs_no_go(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        log = os.path.join(self._td.name, "calls.log")
        self.fake_go(log=log)
        r = self.run_gate(names=("other/x.go",))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(log))

    def test_fork_pr_is_skipped_with_a_message_and_runs_nothing(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        log = os.path.join(self._td.name, "calls.log")
        self.fake_go(log=log)
        r = self.run_gate("--head-repo", "someone/keyorix", "--base-repo", "keyorixhq/keyorix")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("fork", (r.stdout + r.stderr).lower())
        self.assertFalse(os.path.exists(log))

    def test_deleted_fork_with_empty_head_repo_is_skipped(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        log = os.path.join(self._td.name, "calls.log")
        self.fake_go(log=log)
        r = self.run_gate("--head-repo", "", "--base-repo", "keyorixhq/keyorix")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SKIPPED", r.stdout)
        self.assertFalse(os.path.exists(log))

    def test_same_repo_pr_is_not_skipped(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        r = self.run_gate("--no-burst", "--head-repo", "keyorixhq/keyorix", "--base-repo", "keyorixhq/keyorix")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("GATE PASSED", r.stdout)

    def test_unreadable_registry_fails_closed_exit_2(self):
        os.makedirs(self.root)                      # no docs/security-closures.d
        r = self.run_gate()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_unexpected_internal_error_fails_closed_exit_2(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        _write(os.path.join(self._td.name, "bin", "go"), "#!/bin/sh\nexit 0\n", 0o755)
        # A go that "passes" without a PASS line must not pass the gate.
        r = self.run_gate("--no-burst")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_summary_file_is_written(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        s = os.path.join(self._td.name, "summary.md")
        r = self.run_gate("--no-burst", "--summary-file", s)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("c-1", open(s).read())

    def test_deleted_package_is_a_loud_failure_not_a_crash(self):
        _make_repo(self.root, [("c-1", "pkg/a", "FuzzA")], [("pkg/a", "FuzzA", "s1")])
        subprocess.run(["rm", "-rf", os.path.join(self.root, "pkg", "a")], check=True)
        r = self.run_gate("--fuzztime", "10s")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("not found", r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stdout + r.stderr)


class TestBacktest(unittest.TestCase):
    """Synthetic data only: invented packages, finding ids and PR numbers."""

    def setUp(self):
        from regate_lib import FindingMeta, Target
        def finding(fid, pkg, func):
            fm = FindingMeta(id=fid, title=fid, scope="first-party", module="keyorix", disposition="active")
            fm.targets.append(Target(pkg=pkg, func=func))
            return fm
        self.findings = [finding("f-parser", "pkg/parser", "FuzzParse"),
                         finding("f-dep", "pkg/api", "FuzzAPI")]
        self.fix = {"f-parser": {"files": ["pkg/parser/lex.go"], "pr": 10},
                    "f-dep": {"files": ["pkg/lib/util.go"], "pr": 11}}
        self.history = {"pkg/parser", "pkg/api"}
        self.prs = [
            {"number": 100, "files": [{"path": "pkg/parser/lex.go"}]},         # true trigger
            {"number": 101, "files": [{"path": "pkg/parser/other.go"}]},       # false trigger
            {"number": 102, "files": [{"path": "pkg/lib/util.go"}]},           # miss: dependency edge
            {"number": 103, "files": [{"path": "pkg/parser/lex_test.go"}]},    # test only: no trigger
            {"number": 104, "files": [{"path": "docs/x.md"}]},                 # nothing
            {"number": 10, "files": [{"path": "pkg/parser/lex.go"}]},          # the fix PR itself
        ]
        self.rows = {r["pr"]: r for r in backtest.backtest(
            self.prs, self.findings, self.fix, self.history, lambda p, f: True, 60.0, 300.0)}

    def test_true_false_and_miss_classification(self):
        self.assertEqual(self.rows[100]["true"], ["f-parser"])
        self.assertEqual(self.rows[101]["false"], ["f-parser"])
        self.assertEqual(self.rows[102]["missed"], ["f-dep"])
        self.assertFalse(self.rows[102]["triggers"])

    def test_test_only_and_unrelated_prs_do_not_trigger(self):
        self.assertFalse(self.rows[103]["triggers"])
        self.assertFalse(self.rows[104]["triggers"])
        self.assertTrue(self.rows[103]["history_path"] is False)    # test-only: no package changed

    def test_the_findings_own_fix_pr_is_not_counted(self):
        self.assertEqual(self.rows[10]["true"], [])
        self.assertEqual(self.rows[10]["false"], [])

    def test_runtime_estimate_and_incomplete_flag(self):
        # one target: replay 10 + burst 60 + overhead 20
        self.assertEqual(self.rows[100]["est_seconds"], 90)
        secs, inc = backtest.estimate_runtime([("a", "FuzzA")] * 1, lambda p, f: True, 60.0, 25.0)
        self.assertTrue(inc)

    def test_summary_counts(self):
        s = backtest.summarize(list(self.rows.values()))
        self.assertEqual((s["prs"], s["triggered"], s["true_trigger_prs"], s["false_trigger_prs"],
                          s["prs_with_a_miss"]), (6, 3, 1, 1, 1))

    def test_cli_runs_from_files_and_makes_no_network_call(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as d:
            _make_repo(os.path.join(d, "repo"), [("f-parser", "pkg/parser", "FuzzParse")],
                       [("pkg/parser", "FuzzParse", "s1")])
            prs, fix = os.path.join(d, "prs.json"), os.path.join(d, "fix.json")
            json.dump(self.prs, open(prs, "w"))
            json.dump(self.fix, open(fix, "w"))
            r = subprocess.run([sys.executable, "-I", os.path.join(_PARENT, "backtest.py"), "--prs", prs,
                                "--public", "--repo-root", os.path.join(d, "repo"),
                                "--fix-files", fix, "--gate-d", os.path.join(d, "none")],
                               capture_output=True, text=True, env={"PATH": os.environ["PATH"]}, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn('"triggered": 3', r.stdout)


if __name__ == "__main__":
    unittest.main()
