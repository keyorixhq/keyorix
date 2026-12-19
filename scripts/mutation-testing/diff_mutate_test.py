"""Tests for diff_mutate.py: diff -> lines, mutant generation, scope, equivalents,
the result classifier and the gate loop. No real mutation runs: the runner is a fake.
unittest classes, so both `python3 -m unittest` and pytest run them."""
import json
import os
import subprocess
import tempfile
import unittest

import diff_mutate as dm

CONF = """
# comment
pkg|internal/crypto|crypto
pkg|internal/core|core-auth|auth*.go
pkg|internal/storage/store|store-audit|*audit*.go
fuzz|internal/crypto|internal/fuzzx|^Fuzz
"""

DIFF = """diff --git a/internal/crypto/a.go b/internal/crypto/a.go
--- a/internal/crypto/a.go
+++ b/internal/crypto/a.go
@@ -3 +3,2 @@ func x() {
-old
+new1
+new2
@@ -10,2 +11,0 @@
-gone
-gone
@@ -20,0 +21 @@
+added
diff --git a/internal/crypto/gone.go b/internal/crypto/gone.go
--- a/internal/crypto/gone.go
+++ /dev/null
@@ -1,3 +0,0 @@
-x
"""


class ParseDiff(unittest.TestCase):
    def test_new_side_lines(self):
        self.assertEqual(dm.parse_diff(DIFF), {"internal/crypto/a.go": [3, 4, 21]})

    def test_pure_deletion_hunk_adds_no_lines(self):
        d = "--- a/x.go\n+++ b/x.go\n@@ -5,3 +4,0 @@\n-a\n-b\n-c\n"
        self.assertEqual(dm.parse_diff(d), {})

    def test_quoted_path_is_skipped_not_guessed(self):
        d = '--- a/"x y.go"\n+++ "b/x y.go"\n@@ -1 +1 @@\n-a\n+b\n'
        self.assertEqual(dm.parse_diff(d), {})


class Scope(unittest.TestCase):
    def setUp(self):
        self.cfg = dm.parse_config(CONF)

    def test_prefix_and_subpackage(self):
        self.assertEqual(dm.scope_for(self.cfg, "internal/crypto/x.go").label, "crypto")
        self.assertEqual(dm.scope_for(self.cfg, "internal/crypto/awskms/x.go").label, "crypto")
        self.assertIsNone(dm.scope_for(self.cfg, "internal/cryptoinventory/x.go"))

    def test_glob(self):
        self.assertEqual(dm.scope_for(self.cfg, "internal/core/auth_x.go").label, "core-auth")
        self.assertIsNone(dm.scope_for(self.cfg, "internal/core/secrets.go"))
        self.assertEqual(dm.scope_for(self.cfg, "internal/storage/store/local_audit.go").label, "store-audit")
        self.assertIsNone(dm.scope_for(self.cfg, "internal/storage/store/secrets.go"))

    def test_tests_testdata_and_non_go_never_in_scope(self):
        for p in ("internal/crypto/a_test.go", "internal/crypto/testdata/x.go", "internal/crypto/README.md"):
            self.assertIsNone(dm.scope_for(self.cfg, p), p)

    def test_empty_or_bad_config_is_an_error(self):
        with self.assertRaises(dm.ConfigError):
            dm.parse_config("# nothing\n")
        with self.assertRaises(dm.ConfigError):
            dm.parse_config("pkg|only-two\n")
        with self.assertRaises(dm.ConfigError):
            dm.parse_config("pkg|a|b\nwhat|is|this\n")


def muts(src, lines):
    return [(m.line, m.orig, m.repl) for m in dm.generate_mutants("p/x.go", src, set(lines))]


class Generate(unittest.TestCase):
    def test_only_changed_lines(self):
        src = "package p\nfunc f(a, b int) bool {\n\tx := a + b\n\treturn a > b\n}\n"
        self.assertEqual(muts(src, [4]), [(4, ">", ">="), (4, ">", "<=")])
        self.assertEqual(muts(src, [3]), [(3, "+", "-")])
        self.assertEqual(muts(src, [1, 2, 5]), [])

    def test_strings_comments_and_raw_strings_are_not_mutated(self):
        src = 'package p\nvar s = "a > b"\nvar t = `x\n> y\n`\n// z > 1\nvar u = 1 /* a < b */\nvar r = \'>\'\n'
        self.assertEqual(muts(src, range(1, 9)), [])

    def test_unary_minus_vs_binary(self):
        src = "package p\nvar a = -1\nvar b = x - 1\nvar c = x < -1\n"
        self.assertEqual(muts(src, [2]), [(2, "-", "+")])
        self.assertEqual(muts(src, [3]), [(3, "-", "+")])
        self.assertEqual(muts(src, [4]), [(4, "<", "<="), (4, "<", ">="), (4, "-", "+")])

    def test_pointer_deref_channel_and_params_are_not_products(self):
        src = "package p\nfunc f(a *T, c chan int) {\n\tp := *q\n\tc <- 1\n\tv := <-c\n\t*r = 2\n}\n"
        self.assertEqual(muts(src, range(1, 8)), [])

    def test_string_concatenation_and_var_pointer_types_are_not_mutated(self):
        self.assertEqual(muts('package p\nvar a = "x" + y + "z"\n', [2]), [])
        self.assertEqual(muts("package p\nfunc f() {\n\tvar nr *T\n}\n", [3]), [])
        self.assertEqual(muts("package p\ntype s struct {\n\tnr *T\n}\n", [3]), [])
        self.assertEqual(muts('package p\nvar a = x + 1\n', [2]), [(2, "+", "-")])

    def test_star_is_a_product_inside_a_body(self):
        self.assertEqual(muts("package p\nvar a = b * c\n", [2]), [(2, "*", "/")])

    def test_line_start_operator_after_operand_is_not_binary(self):
        # a newline after an operand ends the statement (automatic semicolon)
        self.assertEqual(muts("package p\nfunc f() {\n\tg()\n\t*p = 1\n}\n", [4]), [])

    def test_postfix_and_modulo_and_equality(self):
        self.assertEqual(muts("package p\nfunc f() {\n\ti++\n\tj--\n}\n", [3, 4]), [(3, "++", "--"), (4, "--", "++")])
        self.assertEqual(muts("package p\nvar a = x % y\n", [2]), [(2, "%", "*")])
        self.assertEqual(muts("package p\nvar a = x == y && z != w\n", [2]), [(2, "==", "!="), (2, "!=", "==")])

    def test_float_exponent_sign_is_part_of_the_number(self):
        self.assertEqual(muts("package p\nvar a = 1e-3\n", [2]), [])

    def test_assignment_operators_are_not_mutated(self):
        self.assertEqual(muts("package p\nfunc f() {\n\tx += 1\n\ty <<= 2\n\tz := 1\n}\n", [3, 4, 5]), [])

    def test_apply_and_mismatch(self):
        src = "package p\nvar a = x > y\n"
        m = dm.generate_mutants("p/x.go", src, {2})[0]
        self.assertEqual(dm.apply_mutant(src, m), "package p\nvar a = x >= y\n")
        self.assertEqual(m.mutated_line(src), "var a = x >= y")
        with self.assertRaises(ValueError):
            dm.apply_mutant("package p\nvar a = x < y\n", m)

    def test_multiline_comment_keeps_line_numbers(self):
        src = "package p\n/* a\n b > c */\nvar a = x > y\n"
        self.assertEqual(muts(src, [4]), [(4, ">", ">="), (4, ">", "<=")])


class Select(unittest.TestCase):
    def mk(self, line, n):
        return [dm.Mutant("f.go", line, c, c, ">", r, "t") for c, r in zip(range(1, n + 1), "ab")]

    def test_cap_takes_every_line_before_a_second_mutant_of_any(self):
        ms = self.mk(1, 2) + self.mk(2, 2) + self.mk(3, 2)
        sel, skipped = dm.select_mutants(ms, 3)
        self.assertEqual(sorted(m.line for m in sel), [1, 2, 3])
        self.assertEqual(skipped, 3)

    def test_deterministic_and_no_skip_under_cap(self):
        ms = self.mk(5, 2) + self.mk(1, 2)
        a, s1 = dm.select_mutants(ms, 10)
        b, s2 = dm.select_mutants(list(reversed(ms)), 10)
        self.assertEqual(a, b)
        self.assertEqual((s1, s2), (0, 0))


class Equivalents(unittest.TestCase):
    ROW = "a/x.go\tif n > 0 {\t>\t>=\tn is always >= 1 here because the caller rejects 0\talice\n"

    def test_match_survives_line_drift(self):
        eq = dm.parse_equivalents("# c\n" + self.ROW)
        self.assertTrue(dm.find_equivalent(eq, dm.Mutant("a/x.go", 99, 1, 0, ">", ">=", "if n > 0 {")))
        self.assertIsNone(dm.find_equivalent(eq, dm.Mutant("a/x.go", 99, 1, 0, ">", "<=", "if n > 0 {")))
        self.assertIsNone(dm.find_equivalent(eq, dm.Mutant("a/y.go", 99, 1, 0, ">", ">=", "if n > 0 {")))

    def test_incomplete_or_unjustified_rows_are_rejected(self):
        for bad in ("a/x.go\tl\t>\t>=\tshort\talice\n", "a/x.go\tl\t>\t>=\tlong enough justification text\n",
                    "a/x.go\tl\t>\t>=\t\talice\n"):
            with self.assertRaises(dm.ConfigError):
                dm.parse_equivalents(bad)


class Classify(unittest.TestCase):
    def c(self, rc, out, to=False):
        return dm.classify(dm.RunResult(rc, out, to))

    def test_each_status(self):
        self.assertEqual(self.c(0, "ok  \tp\t0.1s\n"), dm.SURVIVED)
        self.assertEqual(self.c(1, "--- FAIL: TestX (0.00s)\nFAIL\nFAIL\tp\t0.2s\n"), dm.KILLED)
        self.assertEqual(self.c(1, "panic: boom\n\ngoroutine 1\nFAIL\tp\t0.2s\n"), dm.KILLED)
        self.assertEqual(self.c(1, "FAIL\tp [build failed]\n"), dm.NOT_COMPILABLE)
        self.assertEqual(self.c(1, "# p\np/x.go:3:5: invalid operation: operator - not defined\nFAIL\tp [build failed]\n"),
                         dm.NOT_COMPILABLE)
        self.assertEqual(self.c(-1, "", True), dm.TIMED_OUT)

    def test_go_own_timeout_panic_is_timed_out_not_killed(self):
        out = "panic: test timed out after 30s\n\trunning tests:\n\t\tTestX (30s)\n\ngoroutine 1 [running]:\nFAIL\tp\t30.0s\n"
        self.assertEqual(self.c(1, out), dm.TIMED_OUT)

    def test_a_test_that_panics_with_other_text_is_still_a_kill(self):
        self.assertEqual(self.c(1, "panic: runtime error: index out of range\n\ngoroutine 1\nFAIL\tp\t0.2s\n"), dm.KILLED)

    def test_unexplained_failure_is_an_error_never_a_kill(self):
        self.assertEqual(self.c(1, "go: downloading x: network unreachable\n"), dm.ERROR)
        self.assertEqual(self.c(2, ""), dm.ERROR)


class FakeRunner:
    """Scripted runner: result by (package, mutant-source-line substring) read from the overlay."""

    def __init__(self, repo, script, base_rc=0, seconds=1.0):
        self.repo, self.script, self.base_rc, self.seconds = repo, script, base_rc, seconds
        self.calls = []

    def run(self, pkg, overlay, timeout, run_re=""):
        self.calls.append((pkg, overlay is not None, run_re))
        if overlay is None:
            return dm.RunResult(self.base_rc, "FAIL\tp\n" if self.base_rc else "ok\n", False, self.seconds)
        with open(overlay) as fh:
            repl = list(json.load(fh)["Replace"].values())[0]
        with open(repl) as fh:
            text = fh.read()
        for needle, rc, out, to in self.script:
            if needle in text:
                return dm.RunResult(rc, out, to, self.seconds)
        return dm.RunResult(0, "ok\n", False, self.seconds)


SRC = "package crypto\nfunc f(a, b int) bool {\n\tx := a + b\n\ty := a * b\n\treturn a > b && x == y\n}\n"
KILL = (1, "--- FAIL: T\nFAIL\tp\n", False)


def gate(script, limits=None, eq=(), changed=(3, 4, 5), base_rc=0, clock=None, seconds=1.0):
    mut = {"internal/crypto/x.go": dm.generate_mutants("internal/crypto/x.go", SRC, set(changed))}
    runner = FakeRunner("/repo", list(script), base_rc, seconds)
    with tempfile.TemporaryDirectory() as wd:
        kw = {"clock": clock} if clock else {}
        rep = dm.run_gate(mut, {"internal/crypto/x.go": SRC}, dm.parse_config(CONF), list(eq), runner,
                          limits or dm.Limits(workers=1), wd, **kw)
    return rep, runner


class Gate(unittest.TestCase):
    def test_all_killed_passes(self):
        # mutants: a+b -> a-b, a*b -> a/b, a>b -> a>=b / a<=b, x==y -> x!=y
        rep, _ = gate([("a - b", *KILL), ("a / b", *KILL), ("a >= b", *KILL), ("a <= b", *KILL), ("x != y", *KILL)])
        self.assertEqual(rep.status, "pass")
        self.assertEqual(rep.exit_code, dm.EXIT_OK)
        self.assertEqual(rep.generated, rep.selected)
        self.assertTrue(all(r.status == dm.KILLED for r in rep.results))

    def test_survivor_fails_with_file_line_and_mutated_text(self):
        rep, _ = gate([("a / b", *KILL), ("a - b", *KILL), ("a >= b", *KILL), ("a <= b", *KILL)])
        self.assertEqual(rep.status, "survivors")
        self.assertEqual(rep.exit_code, dm.EXIT_SURVIVORS)
        surv = [r for r in rep.results if r.status == dm.SURVIVED]
        self.assertEqual([(r.file, r.line, r.orig, r.repl) for r in surv], [("internal/crypto/x.go", 5, "==", "!=")])
        self.assertEqual(surv[0].mutated_line, "return a > b && x != y")
        self.assertEqual(surv[0].line_text, "return a > b && x == y")

    def test_equivalent_listed_survivor_is_not_a_failure(self):
        eq = dm.parse_equivalents("internal/crypto/x.go\treturn a > b && x == y\t==\t!=\tx and y are both products of the same pair here\talice\n")
        rep, _ = gate([("a / b", *KILL), ("a - b", *KILL), ("a >= b", *KILL), ("a <= b", *KILL)], eq=eq)
        self.assertEqual(rep.exit_code, dm.EXIT_OK)
        self.assertEqual(rep.counts().get(dm.EQUIVALENT), 1)
        self.assertIn("same pair", [r for r in rep.results if r.status == dm.EQUIVALENT][0].note)

    def test_not_compilable_and_timeout_are_reported_not_failed(self):
        rep, _ = gate([("a / b", 1, "FAIL\tp [build failed]\n", False), ("a - b", -1, "", True),
                       ("a >= b", *KILL), ("a <= b", *KILL), ("x != y", *KILL)])
        self.assertEqual(rep.exit_code, dm.EXIT_OK)
        self.assertEqual(rep.counts()[dm.NOT_COMPILABLE], 1)
        self.assertEqual(rep.counts()[dm.TIMED_OUT], 1)

    def test_infrastructure_error_is_never_green(self):
        rep, _ = gate([("a / b", 1, "go: network unreachable\n", False)])
        self.assertEqual(rep.exit_code, dm.EXIT_INFRA)
        self.assertEqual(rep.status, "error")

    def test_red_baseline_stops_before_any_mutant(self):
        rep, runner = gate([], base_rc=1)
        self.assertEqual(rep.exit_code, dm.EXIT_INFRA)
        self.assertEqual(rep.results, [])
        self.assertFalse(any(c[1] for c in runner.calls))

    def test_mutant_cap_is_an_explicit_truncated_result(self):
        script = [("a / b", *KILL), ("a - b", *KILL), ("a >= b", *KILL), ("a <= b", *KILL), ("x != y", *KILL)]
        rep, _ = gate(script, limits=dm.Limits(max_mutants=2, workers=1))
        self.assertEqual(rep.status, "truncated")
        self.assertEqual(rep.exit_code, dm.EXIT_TRUNCATED)
        self.assertEqual(rep.truncated["mutant_cap"], {"cap": 2, "not_run": 3})
        self.assertEqual(len(rep.results), 2)

    def test_survivor_wins_over_truncated(self):
        rep, _ = gate([], limits=dm.Limits(max_mutants=2, workers=1))
        self.assertEqual(rep.status, "survivors")

    def test_wall_clock_cap_is_truncated_not_green(self):
        t = {"now": 0.0}

        def clock():
            t["now"] += 200.0  # every call advances: the 600 s budget runs out after two mutants
            return t["now"]

        rep, _ = gate([("a", *KILL)], limits=dm.Limits(max_seconds=600, workers=1), clock=clock)
        self.assertIn("wall_clock", rep.truncated)
        self.assertNotEqual(rep.status, "pass")
        self.assertNotEqual(rep.exit_code, dm.EXIT_OK)

    def test_go_timeout_panic_from_a_clock_capped_run_is_truncated_not_green(self):
        """The mutant survives given enough time (suite = 100 s), but the wall clock only leaves
        50 s, so go itself kills the run with its own `-timeout` panic. That is not a kill."""
        t = {"now": 0.0}
        suite = 100.0
        go_timeout = ("panic: test timed out after %ds\n\trunning tests:\n\t\tTestX (%ds)\n\n"
                      "goroutine 1 [running]:\nFAIL\tp\t%.1fs\n")

        class R(FakeRunner):
            def run(self, pkg, overlay, timeout, run_re=""):
                if pkg != "internal/crypto":  # the mapped fuzz replay is instant here
                    return dm.RunResult(0, "ok\n", False, 0.0)
                if overlay is None:
                    t["now"] += suite
                    return dm.RunResult(0, "ok\n", False, suite)
                if timeout < suite:
                    t["now"] += timeout
                    return dm.RunResult(1, go_timeout % (timeout, timeout, timeout), False, timeout)
                t["now"] += suite
                return dm.RunResult(0, "ok\n", False, suite)

        mut = {"internal/crypto/x.go": dm.generate_mutants("internal/crypto/x.go", SRC, {3})}
        self.assertEqual(len(mut["internal/crypto/x.go"]), 1)
        with tempfile.TemporaryDirectory() as wd:
            rep = dm.run_gate(mut, {"internal/crypto/x.go": SRC}, dm.parse_config(CONF), [], R("/repo", []),
                              dm.Limits(max_seconds=150, workers=1), wd, clock=lambda: t["now"])
        self.assertEqual(rep.counts().get(dm.KILLED, 0), 0)
        self.assertIn("wall_clock", rep.truncated)
        self.assertEqual(rep.status, "truncated")
        self.assertEqual(rep.exit_code, dm.EXIT_TRUNCATED)

    def test_mapped_fuzz_seed_replay_runs_after_package_tests(self):
        rep, runner = gate([("a / b", *KILL)] * 1, limits=dm.Limits(max_mutants=1, workers=1))
        pkgs = [c[0] for c in runner.calls]
        self.assertIn("internal/fuzzx", pkgs)
        self.assertEqual([c for c in runner.calls if c[0] == "internal/fuzzx"][0][2], "^Fuzz")

    def test_fuzz_replay_can_kill_a_mutant_the_unit_tests_miss(self):
        class R(FakeRunner):
            def run(self, pkg, overlay, timeout, run_re=""):
                if overlay and pkg == "internal/fuzzx":
                    return dm.RunResult(1, "--- FAIL: FuzzX\nFAIL\n", False, 1)
                return super().run(pkg, overlay, timeout, run_re)

        mut = {"internal/crypto/x.go": dm.generate_mutants("internal/crypto/x.go", SRC, {3})}
        with tempfile.TemporaryDirectory() as wd:
            rep = dm.run_gate(mut, {"internal/crypto/x.go": SRC}, dm.parse_config(CONF), [], R("/repo", []),
                              dm.Limits(workers=1), wd)
        self.assertEqual(rep.counts(), {dm.KILLED: 1})

    def test_mutated_file_is_overlaid_not_edited(self):
        rep, runner = gate([("a / b", *KILL)], limits=dm.Limits(max_mutants=1, workers=1))
        self.assertTrue(any(c[1] for c in runner.calls))  # ran with an overlay, not an edited tree
        self.assertEqual(SRC.count("a * b"), 1)


class EndToEnd(unittest.TestCase):
    """diff -> plan on a real throwaway git repo (no go, no mutation)."""

    def sh(self, *a):
        subprocess.run(["git", *a], cwd=self.d, check=True, capture_output=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_GLOBAL": os.devnull})

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = self._t.name
        os.makedirs(os.path.join(self.d, "internal/crypto"))
        os.makedirs(os.path.join(self.d, "internal/other"))
        self.sh("init", "-q", "-b", "main")
        open(f"{self.d}/internal/crypto/a.go", "w").write("package crypto\nfunc f(a int) bool {\n\treturn a > 1\n}\n")
        open(f"{self.d}/internal/other/b.go", "w").write("package other\nfunc g(a int) bool {\n\treturn a > 1\n}\n")
        self.sh("add", "-A"); self.sh("commit", "-q", "-m", "base")
        self.sh("tag", "base")

    def tearDown(self):
        self._t.cleanup()

    def commit(self, path, text):
        open(f"{self.d}/{path}", "w").write(text)
        self.sh("add", "-A"); self.sh("commit", "-q", "-m", "change")

    def test_only_changed_critical_lines_are_planned(self):
        self.commit("internal/crypto/a.go", "package crypto\nfunc f(a int) bool {\n\treturn a >= 2 && a < 9\n}\n")
        self.commit("internal/other/b.go", "package other\nfunc g(a int) bool {\n\treturn a < 1\n}\n")
        changed, sources, m, _ = dm.plan(self.d, "base", "HEAD", dm.parse_config(CONF))
        self.assertEqual(changed, {"internal/crypto/a.go": [3]})
        self.assertEqual([(x.orig, x.repl) for x in m["internal/crypto/a.go"]],
                         [(">=", ">"), (">=", "<"), ("<", "<="), ("<", ">=")])

    def test_head_must_be_checked_out_and_tree_clean(self):
        self.commit("internal/crypto/a.go", "package crypto\nfunc f(a int) bool {\n\treturn a >= 2\n}\n")
        with self.assertRaises(dm.ConfigError):
            dm.plan(self.d, "base", "base", dm.parse_config(CONF))
        open(f"{self.d}/internal/crypto/a.go", "a").write("// dirty\n")
        with self.assertRaises(dm.ConfigError):
            dm.plan(self.d, "base", "HEAD", dm.parse_config(CONF))

    def test_generated_files_are_skipped_with_a_note(self):
        self.commit("internal/crypto/g.go", "// Code generated by x. DO NOT EDIT.\npackage crypto\nvar a = 1 > 0\n")
        changed, _, _, notes = dm.plan(self.d, "base", "HEAD", dm.parse_config(CONF))
        self.assertEqual(changed, {})
        self.assertTrue(any("generated" in n for n in notes))

    def test_cli_no_scope_is_explicit_and_exits_zero(self):
        self.commit("internal/other/b.go", "package other\nfunc g(a int) bool {\n\treturn a < 1\n}\n")
        conf = f"{self.d}/c.conf"
        open(conf, "w").write(CONF)
        out = f"{self.d}/out"
        rc = dm.main(["--repo", self.d, "--base", "base", "--config", conf, "--out", out])
        self.assertEqual(rc, 0)
        res = json.load(open(f"{out}/diff-mutate-result.json"))
        self.assertEqual(res["status"], "no-scope")
        self.assertIn("nothing to mutate", " ".join(res["notes"]))

    def test_cli_dry_run_runs_no_tests(self):
        self.commit("internal/crypto/a.go", "package crypto\nfunc f(a int) bool {\n\treturn a >= 2\n}\n")
        conf = f"{self.d}/c.conf"
        open(conf, "w").write(CONF)
        rc = dm.main(["--repo", self.d, "--base", "base", "--config", conf, "--dry-run", "--out", f"{self.d}/out"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.load(open(f"{self.d}/out/diff-mutate-result.json"))["status"], "dry-run")

    def test_cli_bad_head_is_a_usage_error(self):
        conf = f"{self.d}/c.conf"
        open(conf, "w").write(CONF)
        self.assertEqual(dm.main(["--repo", self.d, "--base", "nope", "--config", conf]), dm.EXIT_USAGE)


class Artifact(unittest.TestCase):
    def test_artifact_lists_survivors_with_both_source_lines(self):
        rep = dm.Report(base="b", head="h")
        rep.results = [dm.MutantResult("id", "a/x.go", 7, ">", ">=", "if a > b {", "if a >= b {", dm.SURVIVED),
                       dm.MutantResult("id2", "a/x.go", 8, "+", "-", "x+1", "x-1", dm.KILLED)]
        with tempfile.TemporaryDirectory() as d:
            p = dm.write_artifact(rep, d)
            self.assertEqual(json.load(open(p))["counts"], {"survived": 1, "killed": 1})
            txt = open(os.path.join(d, "diff-mutate-survivors.txt")).read()
        self.assertIn("a/x.go:7", txt)
        self.assertIn("if a >= b {", txt)
        self.assertNotIn("x-1", txt)

    def test_summary_names_truncation(self):
        rep = dm.Report()
        rep.truncated["mutant_cap"] = {"cap": 2, "not_run": 3}
        self.assertTrue(any("TRUNCATED" in ln and "not green" in ln for ln in dm.summary_lines(rep)))


if __name__ == "__main__":
    unittest.main()
