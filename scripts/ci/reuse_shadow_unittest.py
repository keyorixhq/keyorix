#!/usr/bin/env python3
"""Tests of scripts/ci/reuse-shadow.py and scripts/ci/reuse-shadow-report.sh
(CI-REUSE-SHADOW-1). Run: python3 scripts/ci/reuse_shadow_unittest.py
(scripts/ci/reuse_shadow_test.go runs it under go test)."""
import copy
import glob
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "testdata", "reuse-shadow")
spec = importlib.util.spec_from_file_location("reuse_shadow", os.path.join(HERE, "reuse-shadow.py"))
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)


def load(name):
    with open(os.path.join(DATA, name)) as fh:
        return json.load(fh)


def base_input(**over):
    """A reusable input: both PR checks green, disjoint non-Go/Go files, full jobs green."""
    inp = {
        "run_id": "1", "pr": 1, "head": "h", "base": "b", "merge_base": "m",
        "pr_checks": {"preflight": "success", "lint": "success"},
        "pr_files": ["internal/alpha/a.go"],
        "main_files": ["docs/x.md"],
        "global_guard_dirs": ["./internal/core", "./server/http"],
        "results": {"preflight": "success", "lint": "success"},
        "proven": {"preflight": False, "lint": False},
        "errors": [],
    }
    inp.update(over)
    return inp


class Decide(unittest.TestCase):
    def check(self, inp, reuse, prefix=None, strict=None):
        rec = rs.decide(inp)
        self.assertEqual(rec["would_reuse"], reuse, rec)
        if strict is not None:
            self.assertEqual(rec["would_reuse_strict"], strict, rec)
        if prefix:
            self.assertTrue(any(r.startswith(prefix) for r in rec["reasons"]), rec["reasons"])
        if not rec["would_reuse"]:
            self.assertFalse(rec["would_reuse_strict"], "strict must never reuse what the rule refuses")
        return rec

    def test_real_fixtures(self):
        paths = sorted(glob.glob(os.path.join(DATA, "real-*.json")))
        self.assertGreaterEqual(len(paths), 2)
        for p in paths:
            fx = load(os.path.basename(p))
            with self.subTest(fx["name"]):
                rec = rs.decide(fx["input"])
                exp = fx["expect"]
                for k in ("would_reuse", "would_reuse_strict", "disjoint_files", "full_result"):
                    self.assertEqual(rec[k], exp[k], (k, rec))
                if "reasons" in exp:
                    self.assertEqual(rec["reasons"], exp["reasons"])
                for pre in exp.get("reason_prefixes", []):
                    self.assertTrue(any(r.startswith(pre) for r in rec["reasons"]), rec["reasons"])
                if "strict_reasons" in exp:
                    self.assertEqual(rec["strict_reasons"], exp["strict_reasons"])

    def test_disjoint_is_reusable(self):
        rec = self.check(base_input(), True, strict=True)
        self.assertTrue(rec["disjoint_files"])

    def test_disjoint_go_on_both_sides_is_refused_only_by_strict(self):
        self.check(base_input(main_files=["internal/beta/b.go"]), True, strict=False)

    def test_overlapping_file(self):
        rec = self.check(base_input(main_files=["internal/alpha/a.go", "docs/x.md"]), False, "overlap:internal/alpha/a.go")
        self.assertFalse(rec["disjoint_files"])

    def test_same_package_dir(self):
        self.check(base_input(main_files=["internal/alpha/b.go"]), False, "same-package-dir:internal/alpha")

    def test_global_inputs_either_side(self):
        for f in ["go.mod", "cli/go.sum", "go.work", "operator/go.mod", ".golangci.yml", "Makefile",
                  ".github/workflows/ci.yml", ".github/dependabot.yml", "scripts/ci/run-guards.sh",
                  "scripts/ci/guard-inputs.d/README.md", "internal/testutil/x.go",
                  "internal/faultstorage/faulty_storage_generated.go", "api/proto/v1/x.pb.go",
                  "api/proto/v1/x.proto", "scripts/gen-invariants-index.sh", "buf.gen.yaml", "tools/tools.go",
                  "scripts/ci-test-legs.sh"]:
            with self.subTest(side="pr", file=f):
                self.check(base_input(pr_files=["internal/alpha/a.go", f]), False, "global-input:")
            with self.subTest(side="main", file=f):
                self.check(base_input(main_files=[f]), False, "global-input:")

    def test_guard_inputs_rows_are_not_global(self):
        self.check(base_input(main_files=["scripts/ci/guard-inputs.d/server__http__x_test.go.tsv"]), True)
        self.assertFalse(rs.is_global("scripts/ci/guard-inputs.d/a.tsv"))
        self.assertTrue(rs.is_global("scripts/ci/guard-inputs.d/sub/a.tsv"))

    def test_cap_300(self):
        many = [f"docs/f{i}.md" for i in range(rs.COMPARE_CAP)]
        self.check(base_input(main_files=many), False, "files-cap:")
        self.check(base_input(pr_files=["internal/alpha/a.go"] + many[1:]), False, "files-cap:")
        self.check(base_input(main_files=many[:-1]), True)  # 299: below the cap

    def test_unknown_or_empty_file_lists(self):
        self.check(base_input(main_files=None), False, "files-unknown")
        self.check(base_input(pr_files=None), False, "files-unknown")
        self.check(base_input(pr_files=[]), False, "empty-pr-diff")

    def test_pr_checks_must_both_be_success(self):
        for job in ("preflight", "lint"):
            for concl in ("failure", "skipped", "cancelled", None):
                checks = {"preflight": "success", "lint": "success"}
                checks[job] = concl
                with self.subTest(job=job, conclusion=concl):
                    self.check(base_input(pr_checks=checks), False, f"pr-check-not-success:{job}")
        self.check(base_input(pr_checks={}), False, "pr-check-not-success:preflight")

    def test_guard_package_rule(self):
        self.check(base_input(main_files=["internal/core/x_test.go"]), False, "guard-package-test:")
        # PR-side guard test matters only when main changed Go code.
        self.check(base_input(pr_files=["server/http/y_test.go"], main_files=["docs/x.md"]), True)
        self.check(base_input(pr_files=["server/http/y_test.go"], main_files=["internal/beta/b.go"]), False, "guard-package-test:")

    def test_errors_refuse(self):
        self.check(base_input(errors=["RuntimeError: boom"]), False, "error:")

    def test_full_result(self):
        f = rs.full_result
        no = {"preflight": False, "lint": False}
        self.assertEqual(f({"preflight": "success", "lint": "success"}, no), "success")
        self.assertEqual(f({"preflight": "failure", "lint": "success"}, no), "failure")
        self.assertEqual(f({"preflight": "success", "lint": "failure"}, {"preflight": True, "lint": False}), "failure")
        self.assertEqual(f({"preflight": "success", "lint": "skipped"}, {"preflight": False, "lint": True}), "inconclusive")
        self.assertEqual(f({"preflight": "success", "lint": "success"}, {"preflight": True, "lint": False}), "inconclusive")
        self.assertEqual(f({"preflight": "cancelled", "lint": "success"}, no), "inconclusive")
        self.assertEqual(f({"preflight": "skipped", "lint": "skipped"}, no), "inconclusive")
        self.assertEqual(f({}, {}), "inconclusive")


FAKE_GH = """#!/usr/bin/env python3
import json, os, sys
routes = json.load(open(os.environ["FAKE_GH_ROUTES"]))
path = sys.argv[2]
for prefix, body in routes.items():
    if path.startswith(prefix):
        if body == "FAIL":
            sys.stderr.write("HTTP 502\\n"); sys.exit(1)
        print(json.dumps(body)); sys.exit(0)
sys.stderr.write("no route for " + path + "\\n"); sys.exit(1)
"""


class Collect(unittest.TestCase):
    """collect against a fake gh replaying the real #5807 lookups."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gh = os.path.join(self.tmp, "gh")
        with open(self.gh, "w") as fh:
            fh.write(FAKE_GH)
        os.chmod(self.gh, os.stat(self.gh).st_mode | stat.S_IEXEC)
        fx = load("real-5807.json")["input"]
        R = "repos/keyorixhq/keyorix/"
        self.routes = {
            R + "pulls/5807": {"head": {"sha": fx["head"]}},
            R + "actions/workflows/ci.yml/runs": {"workflow_runs": [{"id": 777}]},
            R + "actions/runs/777/jobs": {"jobs": [{"name": "preflight", "conclusion": "success"},
                                                  {"name": "lint", "conclusion": "success"},
                                                  {"name": "test-suite", "conclusion": "failure"}]},
            R + f"compare/{fx['base']}...{fx['head']}": {"merge_base_commit": {"sha": fx["merge_base"]},
                                                         "files": [{"filename": f} for f in fx["pr_files"]]},
            R + f"compare/{fx['merge_base']}...{fx['base']}": {"merge_base_commit": {"sha": fx["merge_base"]},
                                                               "files": [{"filename": f} for f in fx["main_files"]]},
        }
        self.fx = fx

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_collect(self, routes, **env_over):
        rpath = os.path.join(self.tmp, "routes.json")
        with open(rpath, "w") as fh:
            json.dump(routes, fh)
        out = os.path.join(self.tmp, "rec.json")
        summary = os.path.join(self.tmp, "summary.md")
        env = dict(os.environ, REUSE_SHADOW_GH=self.gh, FAKE_GH_ROUTES=rpath, GITHUB_STEP_SUMMARY=summary,
                   REPO="keyorixhq/keyorix", RUN_ID="50609202226", MG_BASE_SHA=self.fx["base"],
                   REF=f"refs/heads/gh-readonly-queue/main/pr-5807-{self.fx['base']}",
                   PREFLIGHT_RESULT="success", LINT_RESULT="success", PROVEN_PREFLIGHT="false", PROVEN_LINT="false",
                   GLOBAL_GUARDS=os.path.join(HERE, "global-guards.txt"))
        env.update(env_over)
        p = subprocess.run(["python3", os.path.join(HERE, "reuse-shadow.py"), "collect", "--out", out],
                           env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(out) as fh:
            rec = json.loads(fh.read())
        self.assertIn("REUSE-SHADOW ", p.stdout)
        with open(summary) as fh:
            self.assertIn("Reuse shadow", fh.read())
        return rec

    def test_real_5807_replay_matches_the_offline_decision(self):
        rec = self.run_collect(self.routes)
        offline = rs.decide(self.fx)
        for k in ("pr", "head", "merge_base", "would_reuse", "would_reuse_strict", "reasons", "disjoint_files",
                  "pr_files_count", "main_files_count", "full_result"):
            self.assertEqual(rec[k], offline[k], k)

    def test_pr_contains_base_skips_the_second_compare(self):
        routes = copy.deepcopy(self.routes)
        key = next(k for k in routes if "compare/" + self.fx["base"] in k)
        routes[key]["merge_base_commit"]["sha"] = self.fx["base"]
        del routes[next(k for k in routes if "compare/" + self.fx["merge_base"] in k)]
        rec = self.run_collect(routes)
        self.assertEqual(rec["main_files_count"], 0)
        self.assertTrue(rec["would_reuse"], rec)

    def test_api_failure_never_fails_and_never_reuses(self):
        for broken in list(self.routes):
            routes = dict(self.routes)
            routes[broken] = "FAIL"
            with self.subTest(broken=broken.split("/")[3]):
                rec = self.run_collect(routes)
                self.assertFalse(rec["would_reuse"])
                self.assertTrue(any(r.startswith("error:") for r in rec["reasons"]), rec["reasons"])

    def test_missing_compare_files_key_is_unknown(self):
        routes = copy.deepcopy(self.routes)
        del routes[next(k for k in routes if "compare/" + self.fx["merge_base"] in k)]["files"]
        rec = self.run_collect(routes)
        self.assertIn("files-unknown", rec["reasons"])

    def test_bad_ref_and_missing_gh(self):
        rec = self.run_collect(self.routes, REF="refs/heads/main")
        self.assertFalse(rec["would_reuse"])
        rec = self.run_collect(self.routes, REUSE_SHADOW_GH=os.path.join(self.tmp, "no-such-gh"))
        self.assertFalse(rec["would_reuse"])

    def test_red_full_job_is_recorded(self):
        rec = self.run_collect(self.routes, LINT_RESULT="failure")
        self.assertEqual(rec["full_result"], "failure")
        rec = self.run_collect(self.routes, PROVEN_LINT="true", LINT_RESULT="skipped")
        self.assertEqual(rec["full_result"], "inconclusive")


class Report(unittest.TestCase):
    SCRIPT = os.path.join(HERE, "reuse-shadow-report.sh")

    def report(self, *args, env=None):
        return subprocess.run(["bash", self.SCRIPT, *args], capture_output=True, text=True,
                              env=dict(os.environ, **(env or {})))

    def test_fixture_records(self):
        # records/ (made by decide() from the real-5784 input with main's side varied):
        # 1001, 1002 reuse+green; 1003 reuse (not strict), cancelled; 1004 reuse (not
        # strict), preflight red = the dangerous cell; 1005 overlap, red; 1006 go.mod,
        # green; r1001-attempt2.json repeats run 1001 and must count once.
        p = self.report("--dir", os.path.join(DATA, "records"))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        rows = {l.split()[0]: l.split()[1:] for l in p.stdout.splitlines() if l.startswith("would_reuse")}
        # runs conclusive would_reuse DANGEROUS saving
        self.assertEqual(rows["would_reuse"], ["6", "5", "4", "1", "2"])
        self.assertEqual(rows["would_reuse_strict"], ["6", "5", "2", "0", "2"])
        self.assertIn("run 1004 PR #4", p.stdout)
        self.assertIn("NOT safe", p.stdout)

    def test_clean_records_exit_0(self):
        tmp = tempfile.mkdtemp()
        try:
            for name in ("r1001.json", "r1002.json"):
                shutil.copy(os.path.join(DATA, "records", name), tmp)
            p = self.report("--dir", tmp)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("dangerous cell 0", p.stdout)
        finally:
            shutil.rmtree(tmp)

    def test_empty_dir_and_bad_args(self):
        tmp = tempfile.mkdtemp()
        try:
            self.assertEqual(self.report("--dir", tmp).returncode, 2)
        finally:
            shutil.rmtree(tmp)
        self.assertEqual(self.report("--bogus").returncode, 2)
        self.assertEqual(self.report("-n", "x").returncode, 2)

    def test_online_mode_with_fake_gh(self):
        tmp = tempfile.mkdtemp()
        try:
            gh = os.path.join(tmp, "gh")
            with open(gh, "w") as fh:
                fh.write("#!/usr/bin/env bash\n"
                         "if [ \"$1\" = api ]; then printf '1001\\n1002\\n9999\\n'; exit 0; fi\n"
                         "# run download RUN -R repo -n NAME -D DIR\n"
                         "run=$3; dir=$9; src=\"$FIXDIR/r$run.json\"\n"
                         "[ -f \"$src\" ] || exit 1\n"
                         "mkdir -p \"$dir\" && cp \"$src\" \"$dir/\"\n")
            os.chmod(gh, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- owner-only executable fake gh in a private tmp dir
            p = self.report("-n", "3", env={"GH": gh, "FIXDIR": os.path.join(DATA, "records"), "TMPDIR": tmp})
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("Downloaded 2 records", p.stderr)
            self.assertIn("run 9999: no reuse-shadow-9999 artifact", p.stderr)
            rows = {l.split()[0]: l.split()[1:] for l in p.stdout.splitlines() if l.startswith("would_reuse")}
            self.assertEqual(rows["would_reuse"][0], "2")
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main(verbosity=1)
