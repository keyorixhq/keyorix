#!/usr/bin/env python3
"""Diff-scoped mutation gate (DIFF-MUTATION-GATE-1). See docs/fuzzing/diff-mutation-gate.md.

Input: a base ref and a head ref (head must be the checked-out tree). The gate
takes the Go lines the diff adds or changes in non-test files of the packages
listed in diff-mutate.conf, generates mutants ONLY on those lines with the
operator set gremlins enables by default, runs the tests of the affected
package (which include the package's own Fuzz seed replays) plus the mapped
fuzz seed replays, and classifies every mutant.

gremlins cannot select mutants by line (`--diff` selects 0 mutants in this
build, see docs/fuzzing/mutation-resumable.md), so this tool has its own small
token-level mutator. Mutants are applied through `go test -overlay`, so the
working tree is never edited and a killed run leaves nothing to restore.

Exit status: 0 pass (or nothing in scope), 1 survivor without an equivalents
entry, 2 usage/config error, 3 baseline red or infrastructure error,
4 truncated (cap or wall-clock reached; 0 with --allow-truncated).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Callable, Optional

# ---- statuses and exit codes ------------------------------------------------
KILLED, SURVIVED, EQUIVALENT, TIMED_OUT, NOT_COMPILABLE, ERROR, NOT_RUN = (
    "killed", "survived", "equivalent", "timed-out", "not-compilable", "error", "not-run")
EXIT_OK, EXIT_SURVIVORS, EXIT_USAGE, EXIT_INFRA, EXIT_TRUNCATED = 0, 1, 2, 3, 4


class ConfigError(Exception):
    pass


def log(msg: str) -> None:
    print(f"diff-mutate: {time.strftime('%H:%M:%S')} {msg}", file=sys.stderr, flush=True)


# ---- config -----------------------------------------------------------------
@dataclass
class Scope:
    prefix: str
    label: str
    glob: str = ""


@dataclass
class Config:
    scopes: list = field(default_factory=list)
    fuzzmap: list = field(default_factory=list)  # (prefix, extra package, -run regex)


def parse_config(text: str) -> Config:
    cfg = Config()
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        f = [p.strip() for p in line.split("|")]
        if f[0] == "pkg" and 3 <= len(f) <= 4:
            cfg.scopes.append(Scope(f[1].strip("/"), f[2], f[3] if len(f) == 4 else ""))
        elif f[0] == "fuzz" and len(f) == 4 and f[1] and f[2] and f[3]:
            cfg.fuzzmap.append((f[1].strip("/"), f[2], f[3]))
        else:
            raise ConfigError(f"config line {n}: expected 'pkg|<dir>|<label>[|<file-glob>]' or 'fuzz|<dir>|<package>|<-run regex>': {raw!r}")
    if not cfg.scopes:
        raise ConfigError("config has no 'pkg|' lines: an empty scope would pass every PR")
    return cfg


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def scope_for(cfg: Config, path: str) -> Optional[Scope]:
    """The scope a changed file belongs to, or None. Test files, testdata and
    non-Go files are never in scope."""
    if not path.endswith(".go") or path.endswith("_test.go") or "/testdata/" in "/" + path:
        return None
    for s in cfg.scopes:
        if _under(path, s.prefix) and (not s.glob or fnmatch.fnmatch(os.path.basename(path), s.glob)):
            return s
    return None


# ---- diff -> changed lines --------------------------------------------------
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_diff(text: str) -> dict:
    """Unified diff (-U0) -> {path: sorted list of added/changed line numbers in the new file}."""
    out: dict = {}
    cur = None
    for line in text.splitlines():
        if line.startswith("+++ "):
            p = line[4:]
            if p == "/dev/null":
                cur = None
            elif p.startswith('"'):
                cur = None  # quoted (unusual) path: never silently guess
                log(f"skipping quoted path in diff: {p}")
            else:
                cur = p[2:] if p.startswith("b/") else p
        elif cur is not None:
            m = _HUNK.match(line)
            if m:
                start = int(m.group(1))
                count = 1 if m.group(2) is None else int(m.group(2))
                if count:
                    out.setdefault(cur, set()).update(range(start, start + count))
    return {p: sorted(v) for p, v in out.items()}


# ---- Go lexer and mutant generation ----------------------------------------
KEYWORDS = {"break", "case", "chan", "const", "continue", "default", "defer", "else", "fallthrough", "for",
            "func", "go", "goto", "if", "import", "interface", "map", "package", "range", "return", "select",
            "struct", "switch", "type", "var"}
_OPS3 = ("<<=", ">>=", "&^=", "...")
_OPS2 = ("&&", "||", "<-", "++", "--", "==", "!=", "<=", ">=", ":=", "+=", "-=", "*=", "/=", "%=", "&=", "|=",
         "^=", "<<", ">>", "&^")
_NUM = re.compile(r"0[xX][0-9a-fA-F_.]*(?:[pP][+-]?\d+)?i?|0[bBoO][0-9_]+i?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?i?")
_IDENT = re.compile(r"[^\W\d]\w*", re.UNICODE)


@dataclass(frozen=True)
class Tok:
    kind: str  # ident num str char op
    text: str
    line: int
    col: int
    off: int


def tokenize(src: str) -> list:
    toks, i, n, line, ls = [], 0, len(src), 1, 0
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1; i += 1; ls = i; continue
        if c in " \t\r":
            i += 1; continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += src.count("\n", i, j)
            k = src.rfind("\n", i, j)
            if k >= 0:
                ls = k + 1
            i = j
            continue
        start, sline, scol = i, line, i - ls + 1
        if c == "`":
            j = src.find("`", i + 1)
            j = n if j < 0 else j + 1
            toks.append(Tok("str", src[i:j], sline, scol, start))
            line += src.count("\n", i, j)
            k = src.rfind("\n", i, j)
            if k >= 0:
                ls = k + 1
            i = j
            continue
        if c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            toks.append(Tok("str" if c == '"' else "char", src[i:j], sline, scol, start))
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _NUM.match(src, i)
            toks.append(Tok("num", m.group(0), sline, scol, start))
            i = m.end()
            continue
        m = _IDENT.match(src, i)
        if m:
            toks.append(Tok("ident", m.group(0), sline, scol, start))
            i = m.end()
            continue
        for op in _OPS3 + _OPS2:
            if src.startswith(op, i):
                break
        else:
            op = c
        toks.append(Tok("op", op, sline, scol, start))
        i += len(op)
    return toks


# gremlins v0.6.0 default operator set (ARITHMETIC_BASE, CONDITIONALS_BOUNDARY,
# CONDITIONALS_NEGATION, INCREMENT_DECREMENT, INVERT_NEGATIVES). The default-off
# ones (INVERT_ASSIGNMENTS, INVERT_BITWISE, INVERT_LOGICAL, INVERT_LOOPCTRL,
# REMOVE_SELF_ASSIGNMENTS, INVERT_BWASSIGN) are not generated, same as run-mutation.sh.
BINARY = {
    ">": (">=", "<="), ">=": (">", "<"), "<": ("<=", ">="), "<=": ("<", ">"),
    "==": ("!=",), "!=": ("==",),
    "+": ("-",), "-": ("+",), "*": ("/",), "/": ("*",), "%": ("*",),
}
POSTFIX = {"++": "--", "--": "++"}


@dataclass(frozen=True)
class Mutant:
    file: str
    line: int
    col: int
    off: int
    orig: str
    repl: str
    line_text: str  # the original source line, trimmed

    @property
    def id(self) -> str:
        return f"{self.file}:{self.line}:{self.col}:{self.orig}->{self.repl}"

    def mutated_line(self, src: str) -> str:
        lines = apply_mutant(src, self).splitlines()
        return lines[self.line - 1].strip() if self.line <= len(lines) else ""


def apply_mutant(src: str, m: Mutant) -> str:
    if src[m.off:m.off + len(m.orig)] != m.orig:
        raise ValueError(f"source does not match mutant {m.id}")
    return src[:m.off] + m.repl + src[m.off + len(m.orig):]


def _operand_end(t: Tok) -> bool:
    if t.kind in ("num", "str", "char"):
        return True
    if t.kind == "ident":
        return t.text not in KEYWORDS
    return t.text in (")", "]", "}")


def _pointer_type_star(toks: list, idx: int, lines: list) -> bool:
    """`a *T` in a signature, `var a *T` or a struct field is a pointer type, not a product
    (a statement cannot start `a * b`, and `var a *T` / `func (a *T)` are declarations)."""
    t, prev = toks[idx], toks[idx - 1]
    first = lines[t.line - 1].lstrip() if t.line <= len(lines) else ""
    if first.startswith(("func ", "type ")):
        return True
    before = toks[idx - 2] if idx >= 2 else None
    if before is not None and before.line == t.line and before.text in ("var", "const"):
        return True
    return before is None or before.line != prev.line  # `field *T` at the start of a line


def generate_mutants(path: str, src: str, changed: set) -> list:
    toks = tokenize(src)
    lines = src.splitlines()
    out = []
    for idx, t in enumerate(toks):
        if t.kind != "op" or t.line not in changed:
            continue
        prev = toks[idx - 1] if idx else None
        # Go inserts a semicolon after an operand at a line end, so a binary
        # operator always has its left operand on the same line.
        binary = prev is not None and prev.line == t.line and _operand_end(prev)
        repls: tuple = ()
        if t.text in POSTFIX:
            repls = (POSTFIX[t.text],)
        elif t.text == "-" and not binary:
            repls = ("+",)  # INVERT_NEGATIVES
        elif t.text in BINARY and binary:
            nxt = toks[idx + 1] if idx + 1 < len(toks) else None
            # a string operand makes -, *, / and % a compile error: skip what cannot build
            if t.text in ("+", "-", "*", "/", "%") and "str" in (prev.kind, nxt.kind if nxt else ""):
                continue
            if t.text == "*" and _pointer_type_star(toks, idx, lines):
                continue
            repls = BINARY[t.text]
        text = lines[t.line - 1].strip() if t.line <= len(lines) else ""
        for r in repls:
            out.append(Mutant(path, t.line, t.col, t.off, t.text, r, text))
    return out


def select_mutants(mutants: list, cap: int) -> tuple:
    """Deterministic cap: the first mutant of every changed line before the second
    of any, so a cap never leaves a changed line unmutated while another has two.
    Returns (selected, skipped_count)."""
    rank: dict = {}
    keyed = []
    for m in sorted(mutants, key=lambda x: (x.file, x.line, x.col, x.repl)):
        k = (m.file, m.line)
        keyed.append((rank.get(k, 0), m.file, m.line, m.col, m.repl, m))
        rank[k] = rank.get(k, 0) + 1
    keyed.sort(key=lambda x: x[:5])
    ordered = [x[-1] for x in keyed]
    return ordered[:cap], max(0, len(ordered) - cap)


# ---- equivalents ------------------------------------------------------------
@dataclass(frozen=True)
class Equivalent:
    file: str
    line_text: str
    orig: str
    repl: str
    justification: str
    reviewer: str


def parse_equivalents(text: str) -> list:
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        f = raw.split("\t")
        if len(f) != 6 or not all(x.strip() for x in f):
            raise ConfigError(f"equivalents line {n}: need 6 non-empty tab-separated fields "
                              "(file, source line, from, to, justification, reviewed-by)")
        if len(f[4].strip()) < 20:
            raise ConfigError(f"equivalents line {n}: justification is too short to be a reason")
        out.append(Equivalent(*(x.strip() for x in f)))
    return out


def find_equivalent(eq: list, m: Mutant) -> Optional[Equivalent]:
    for e in eq:
        if e.file == m.file and e.line_text == m.line_text and e.orig == m.orig and e.repl == m.repl:
            return e
    return None


# ---- running and classifying -------------------------------------------------
@dataclass
class RunResult:
    returncode: int
    output: str
    timed_out: bool = False
    seconds: float = 0.0


_BUILD_FAILED = re.compile(r"\[(?:build|setup) failed\]|^# [^\n]+\n[^\n]*\.go:\d+:\d+:", re.M)
_TEST_FAILED = re.compile(r"^(?:--- FAIL|FAIL\t|panic: |fatal error: |==================)", re.M)
# go's own -timeout fires before our subprocess timeout (timeout + 20 s); its panic is a clock cut, not a kill
_GO_TIMEOUT = re.compile(r"^panic: test timed out after ", re.M)


def classify(r: RunResult) -> str:
    """go test result -> mutant status. A non-zero exit that is neither a compile
    failure nor a visible test failure is an error, never a kill (fail closed)."""
    if r.timed_out:
        return TIMED_OUT
    if r.returncode == 0:
        return SURVIVED
    if _BUILD_FAILED.search(r.output):
        return NOT_COMPILABLE
    if _GO_TIMEOUT.search(r.output):
        return TIMED_OUT
    if _TEST_FAILED.search(r.output):
        return KILLED
    return ERROR


class GoRunner:
    """Runs `go test` for one package, optionally with an overlay file."""

    def __init__(self, repo: str, env: Optional[dict] = None):
        self.repo = repo
        self.env = dict(os.environ if env is None else env)
        flags = [f for f in self.env.get("GOFLAGS", "").split() if f != "-trimpath"]
        self.env["GOFLAGS"] = " ".join(flags)  # -trimpath breaks source-locating tests (as gotest.sh)
        gt = self.env.get("GOTMPDIR")
        if gt:
            os.makedirs(gt, exist_ok=True)

    def run(self, pkg: str, overlay: Optional[str], timeout: float, run_re: str = "") -> RunResult:
        cmd = ["go", "test", "-count=1", "-failfast", f"-timeout={max(int(timeout), 1)}s"]
        if overlay:
            cmd.append(f"-overlay={overlay}")
        if run_re:
            cmd += ["-run", run_re]
        cmd.append("./" + pkg)
        t0 = time.monotonic()
        try:
            p = subprocess.run(cmd, cwd=self.repo, env=self.env, capture_output=True, text=True,
                               errors="replace", timeout=timeout + 20)
            return RunResult(p.returncode, p.stdout + p.stderr, False, time.monotonic() - t0)
        except subprocess.TimeoutExpired as e:
            return RunResult(-1, str(e.output or ""), True, time.monotonic() - t0)


@dataclass
class MutantResult:
    id: str
    file: str
    line: int
    orig: str
    repl: str
    line_text: str
    mutated_line: str
    status: str
    seconds: float = 0.0
    note: str = ""


@dataclass
class Limits:
    max_mutants: int = 60
    max_seconds: float = 600.0
    workers: int = 2
    min_mutant_timeout: float = 30.0


def extra_packages(cfg: Config, pkg: str) -> list:
    return [(extra, rx) for prefix, extra, rx in cfg.fuzzmap if _under(pkg, prefix)]


def run_tests(runner, cfg: Config, pkg: str, overlay: Optional[str], timeout: float) -> RunResult:
    """Affected package first, then each mapped fuzz seed replay; stop at the first
    non-zero result (a kill needs only one failing test)."""
    r = runner.run(pkg, overlay, timeout)
    if r.returncode != 0 or r.timed_out:
        return r
    total = r.seconds
    for extra, rx in extra_packages(cfg, pkg):
        r2 = runner.run(extra, overlay, timeout, rx)
        total += r2.seconds
        if r2.returncode != 0 or r2.timed_out:
            r2.seconds = total
            return r2
    r.seconds = total
    return r


@dataclass
class Report:
    base: str = ""
    head: str = ""
    status: str = "pass"  # pass | no-scope | no-mutants | survivors | truncated | error
    exit_code: int = EXIT_OK
    changed: dict = field(default_factory=dict)
    generated: int = 0
    selected: int = 0
    truncated: dict = field(default_factory=dict)
    baseline: dict = field(default_factory=dict)
    results: list = field(default_factory=list)
    seconds: float = 0.0
    notes: list = field(default_factory=list)

    def counts(self) -> dict:
        c: dict = {}
        for r in self.results:
            c[r.status] = c.get(r.status, 0) + 1
        return c


def run_gate(mutants_by_file: dict, sources: dict, cfg: Config, equivalents: list, runner, limits: Limits,
             workdir: str, clock: Callable[[], float] = time.monotonic, report: Optional[Report] = None) -> Report:
    """mutants_by_file: {path: [Mutant]}; sources: {path: original text}. The runner
    is injected so unit tests never run a real mutation."""
    rep = report or Report()
    t_start = clock()
    all_m = [m for ms in mutants_by_file.values() for m in ms]
    rep.generated = len(all_m)
    chosen, skipped = select_mutants(all_m, limits.max_mutants)
    rep.selected = len(chosen)
    if skipped:
        rep.truncated["mutant_cap"] = {"cap": limits.max_mutants, "not_run": skipped}

    # baseline: the unmutated tree must be green, and its time sizes the mutant timeout
    pkgs = sorted({os.path.dirname(m.file) for m in chosen})
    base_s: dict = {}
    for p in pkgs:
        r = run_tests(runner, cfg, p, None, limits.max_seconds)
        base_s[p] = r.seconds
        rep.baseline[p] = {"returncode": r.returncode, "seconds": round(r.seconds, 1), "timed_out": r.timed_out}
        if r.returncode != 0 or r.timed_out:
            rep.status, rep.exit_code = "error", EXIT_INFRA
            rep.notes.append(f"baseline red or timed out for ./{p}: the gate cannot judge mutants against a failing suite")
    if rep.exit_code == EXIT_INFRA:
        rep.seconds = clock() - t_start
        return rep

    done_lock = threading.Lock()
    deadline = t_start + limits.max_seconds

    def one(m: Mutant) -> MutantResult:
        src = sources[m.file]
        mutated = apply_mutant(src, m)
        mline = mutated.splitlines()[m.line - 1].strip() if m.line <= len(mutated.splitlines()) else ""
        base_res = MutantResult(m.id, m.file, m.line, m.orig, m.repl, m.line_text, mline, NOT_RUN)
        remaining = deadline - clock()
        if remaining <= 1:
            return base_res
        h = hashlib.sha256(m.id.encode()).hexdigest()[:16]
        mfile = os.path.join(workdir, f"{h}.go")
        ovl = os.path.join(workdir, f"{h}.json")
        with open(mfile, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(mutated)
        with open(ovl, "w") as fh:
            json.dump({"Replace": {os.path.abspath(os.path.join(runner.repo, m.file)): mfile}}, fh)
        pkg = os.path.dirname(m.file)
        want = max(limits.min_mutant_timeout, 3 * base_s.get(pkg, 0))
        capped = remaining < want  # the clock, not the suite size, set this run's timeout
        to = min(want, remaining)
        r = run_tests(runner, cfg, pkg, ovl, to)
        base_res.seconds = round(r.seconds, 1)
        base_res.status = classify(r)
        if base_res.status == SURVIVED and find_equivalent(equivalents, m):
            base_res.status = EQUIVALENT
            base_res.note = find_equivalent(equivalents, m).justification
        if base_res.status == ERROR:
            base_res.note = r.output[-300:]
        if base_res.status == TIMED_OUT and (capped or clock() >= deadline - 1):
            base_res.status = NOT_RUN  # cut by the wall clock, not a verdict
        with done_lock:
            log(f"mutant {m.file}:{m.line} {m.orig}->{m.repl}: {base_res.status}" if not _quiet_ci() else f"mutant done: {base_res.status}")
        return base_res

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, limits.workers)) as ex:
        results = list(ex.map(one, chosen))
    rep.results = results
    not_run = [r for r in results if r.status == NOT_RUN]
    if not_run:
        rep.truncated["wall_clock"] = {"max_seconds": limits.max_seconds, "not_run": len(not_run)}
    rep.results = [r for r in results if r.status != NOT_RUN]
    rep.seconds = clock() - t_start
    finish(rep)
    return rep


def finish(rep: Report) -> None:
    c = rep.counts()
    if c.get(ERROR):
        rep.status, rep.exit_code = "error", EXIT_INFRA
    elif c.get(SURVIVED):
        rep.status, rep.exit_code = "survivors", EXIT_SURVIVORS
    elif rep.truncated:
        rep.status, rep.exit_code = "truncated", EXIT_TRUNCATED
    else:
        rep.status, rep.exit_code = "pass", EXIT_OK


def _quiet_ci() -> bool:
    return bool(os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"))


# ---- git plumbing ------------------------------------------------------------
def git(repo: str, *args: str) -> str:
    p = subprocess.run(["git", "-c", "core.quotepath=false", *args], cwd=repo, capture_output=True, text=True,
                       errors="surrogateescape")
    if p.returncode != 0:
        raise ConfigError(f"git {' '.join(args)} failed: {p.stderr.strip()}")
    return p.stdout


def read_source(path: str, repo: str) -> str:
    with open(os.path.join(repo, path), encoding="utf-8", errors="surrogateescape", newline="") as fh:
        return fh.read()


def is_generated(src: str) -> bool:
    return any("Code generated" in ln and "DO NOT EDIT" in ln for ln in src.splitlines()[:25])


def plan(repo: str, base: str, head: str, cfg: Config, merge_base: bool = False, check_head: bool = True) -> tuple:
    """-> (changed {path: [lines]} restricted to scope, sources {path: text}, mutants_by_file, notes)."""
    if check_head:
        if git(repo, "rev-parse", "HEAD").strip() != git(repo, "rev-parse", head + "^{commit}").strip():
            raise ConfigError(f"HEAD is not {head}: check out the head ref first (the tests run on the working tree)")
        if git(repo, "status", "--porcelain", "--untracked-files=no").strip():
            raise ConfigError("working tree has modified tracked files: the gate tests the tree it is in")
    if merge_base:
        base = git(repo, "merge-base", base, head).strip()
    diff = git(repo, "diff", "-U0", "--no-color", "--no-renames", base, head, "--", "*.go")
    notes, changed, sources, muts = [], {}, {}, {}
    for path, lines in sorted(parse_diff(diff).items()):
        if scope_for(cfg, path) is None:
            continue
        if not os.path.exists(os.path.join(repo, path)):
            continue
        src = read_source(path, repo)
        if is_generated(src):
            notes.append(f"skipped generated file {path}")
            continue
        changed[path] = lines
        sources[path] = src
        muts[path] = generate_mutants(path, src, set(lines))
    return changed, sources, muts, notes


# ---- artifact ----------------------------------------------------------------
def write_artifact(rep: Report, outdir: str) -> str:
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, "diff-mutate-result.json")
    d = asdict(rep)
    d["counts"] = rep.counts()
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(d, fh, indent=1)
    os.replace(tmp, path)
    surv = [r for r in rep.results if r.status in (SURVIVED, ERROR)]
    with open(os.path.join(outdir, "diff-mutate-survivors.txt"), "w") as fh:
        for r in surv:
            fh.write(f"{r.status.upper()} {r.file}:{r.line}: {r.orig} -> {r.repl}\n    original: {r.line_text}\n    mutated:  {r.mutated_line}\n")
    return path


def summary_lines(rep: Report) -> list:
    c = rep.counts()
    out = [f"status={rep.status} changed_files={len(rep.changed)} changed_lines={sum(len(v) for v in rep.changed.values())} "
           f"generated={rep.generated} selected={rep.selected} " + " ".join(f"{k}={v}" for k, v in sorted(c.items())) +
           f" seconds={rep.seconds:.0f}"]
    for k, v in rep.truncated.items():
        out.append(f"TRUNCATED ({k}): {json.dumps(v)}: the result is incomplete, not green")
    out += [f"note: {n}" for n in rep.notes]
    return out


def main(argv: Optional[list] = None) -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--merge-base", action="store_true", help="use merge-base(base, head) as the diff base (PR mode)")
    ap.add_argument("--repo", default=os.getcwd())
    ap.add_argument("--config", default=os.path.join(here, "diff-mutate.conf"))
    ap.add_argument("--equivalents", default=os.path.join(here, "diff-mutate-equivalents.tsv"))
    ap.add_argument("--out", default="", help="private artifact directory (default: <repo>/.scratch/diff-mutate/<head>)")
    ap.add_argument("--max-mutants", type=int, default=60)
    ap.add_argument("--max-seconds", type=float, default=600.0)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--allow-truncated", action="store_true", help="advisory mode: a truncated run exits 0 (still reported)")
    ap.add_argument("--dry-run", action="store_true", help="print changed lines and mutant counts; run no tests")
    ap.add_argument("--show-survivors", action="store_true", help="print survivors to stderr (default off when CI is set)")
    a = ap.parse_args(argv)
    t0 = time.monotonic()
    try:
        cfg = parse_config(open(a.config).read())
        eq = parse_equivalents(open(a.equivalents).read()) if os.path.exists(a.equivalents) else []
        log(f"planning: {a.base}..{a.head} in {a.repo}")
        changed, sources, muts, notes = plan(a.repo, a.base, a.head, cfg, a.merge_base)
    except (ConfigError, OSError) as e:
        print(f"diff-mutate: {e}", file=sys.stderr)
        return EXIT_USAGE
    head_sha = git(a.repo, "rev-parse", "--short=12", a.head).strip()
    rep = Report(base=a.base, head=head_sha, changed=changed, notes=notes)
    outdir = a.out or os.path.join(a.repo, ".scratch", "diff-mutate", head_sha)
    ngen = sum(len(v) for v in muts.values())
    log(f"in scope: {len(changed)} files, {sum(len(v) for v in changed.values())} changed lines, {ngen} mutants")
    if not changed:
        rep.status = "no-scope"
        rep.notes.append("no changed line in a configured security-critical package: nothing to mutate")
    elif ngen == 0:
        rep.status = "no-mutants"
        rep.notes.append("changed lines in scope carry no mutable operator (comments, declarations, calls only)")
    elif a.dry_run:
        rep.status, rep.generated, rep.selected = "dry-run", ngen, min(ngen, a.max_mutants)
    else:
        runner = GoRunner(a.repo)
        limits = Limits(a.max_mutants, a.max_seconds, a.workers)
        with tempfile.TemporaryDirectory(prefix="diffmut.", dir=os.environ.get("GOTMPDIR") or None) as wd:
            run_gate(muts, sources, cfg, eq, runner, limits, wd, report=rep)
    rep.seconds = rep.seconds or (time.monotonic() - t0)
    path = write_artifact(rep, outdir)
    for ln in summary_lines(rep):
        print(ln)
    print(f"artifact: {path} (private: it names weak spots, never paste it into a PR comment)")
    show = a.show_survivors or not _quiet_ci()
    for r in rep.results:
        if r.status in (SURVIVED, ERROR) and show:
            print(f"{r.status.upper()}: {r.file}:{r.line}: {r.orig} -> {r.repl}\n    original: {r.line_text}\n    mutated:  {r.mutated_line}", file=sys.stderr)
    code = rep.exit_code
    if rep.status == "truncated" and a.allow_truncated:
        code = EXIT_OK
    return code


if __name__ == "__main__":
    sys.exit(main())
