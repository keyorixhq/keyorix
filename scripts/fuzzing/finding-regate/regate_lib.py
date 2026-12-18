"""regate_lib.py: finding-regate library — deterministic, no network, standard library only.

Mapping strategy (in priority order):
  1. Crasher-path decoding: crashers/keyorix/<module_enc>/<FuncName>/<hash>
     → strip the keyorix module prefix → repo-relative package path
     → look up FuncName in targets.d to validate the package (targets.d wins if present)
  2. repro.regression_test field: first whitespace-separated token that looks like a
     Go package path → package; Fuzz* words in the same value → func names
  3. fix_prs changed-files derivation: NOT implemented here — requires network or a
     git-log query. Documented as future work.

What this does NOT map:
- Upstream findings (scope != first-party, module != keyorix): logged, not run.
- Findings whose crashers live outside crashers/keyorix/ (e.g. hostile-backend,
  dashdiag): those fuzz targets are not in this repo's targets.d.
- Findings with no crasher and no reg_test with a recognisable package path.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Callable

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

KEYORIX_MODULE_ENC_PREFIX = "github.com_keyorixhq_keyorix_"
_PKG_RE = re.compile(r"^[a-z][a-z0-9/._-]*(?:/[a-z][a-z0-9/._-]*)*$")
_FUZZ_RE = re.compile(r"\bFuzz[A-Za-z0-9]+\b")


@dataclass
class Target:
    pkg: str       # repo-relative Go package path, e.g. "internal/connect"
    func: str      # Fuzz function name, e.g. "FuzzAWSSMConnectorResponse"


@dataclass
class FindingMeta:
    id: str
    title: str
    scope: str
    module: str
    disposition: str
    targets: list[Target] = field(default_factory=list)
    seed_names: list[str] = field(default_factory=list)   # entries in testdata/fuzz/<func>/


@dataclass
class RunResult:
    finding_id: str
    target: Target
    seed_name: str | None     # None → burst run
    ok: bool
    output: str
    error_msg: str = ""


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_target_map(targets_d: str) -> dict[str, str]:
    """Return {FuncName: package_path} from scripts/fuzzing/targets.d/*.conf files."""
    out: dict[str, str] = {}
    for fname in sorted(os.listdir(targets_d)):
        if not fname.endswith(".conf"):
            continue
        fpath = os.path.join(targets_d, fname)
        with open(fpath) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split("|")
                if len(parts) < 2:
                    continue
                pkg, func = parts[0].strip(), parts[1].strip()
                if pkg and func:
                    out[func] = pkg
    return out


def derive_finding_targets(finding: dict, target_map: dict[str, str]) -> list[Target]:
    """Derive (pkg, func) pairs from a finding using the three derivation methods."""
    result: list[Target] = []
    seen: set[tuple[str, str]] = set()

    def add(pkg: str, func: str) -> None:
        key = (pkg, func)
        if key not in seen:
            seen.add(key)
            result.append(Target(pkg=pkg, func=func))

    # Method 1: crasher path decoding
    for crasher in finding.get("crashers", []):
        parts = crasher.split("/")
        # Format: crashers/keyorix/<module_enc>/<FuncName>/<hash>
        if len(parts) < 4:
            continue
        if parts[0] != "crashers" or parts[1] != "keyorix":
            continue
        module_enc = parts[2]
        func = parts[3]
        # Validate: func must look like Fuzz*
        if not func.startswith("Fuzz"):
            continue
        # targets.d takes precedence for the package path
        if func in target_map:
            add(target_map[func], func)
        elif module_enc.startswith(KEYORIX_MODULE_ENC_PREFIX):
            # Decode: strip prefix, replace _ with /
            suffix = module_enc[len(KEYORIX_MODULE_ENC_PREFIX):]
            pkg = suffix.replace("_", "/")
            add(pkg, func)

    # Method 2: repro.regression_test field
    reg = finding.get("repro", {}).get("regression_test", "") or ""
    if reg:
        # Must not look like a private ~/proj/ path
        if not reg.startswith("~/"):
            # Pass 2a: extract any Fuzz* names and look them up in targets.d first.
            # This catches "cli FuzzDotenvRoundTrip, ..." where "cli" alone has no slash
            # but the Fuzz* names are authoritative.
            funcs_in_reg = _FUZZ_RE.findall(reg)
            funcs_resolved = [f for f in funcs_in_reg if f in target_map]
            for func in funcs_resolved:
                add(target_map[func], func)

            # Pass 2b: first token that looks like a full Go package path (requires "/")
            first = reg.split()[0] if reg.split() else ""
            if first and _PKG_RE.match(first) and "/" in first:
                pkg = first
                if funcs_in_reg:
                    for func in funcs_in_reg:
                        # use targets.d pkg if available, else the stated pkg
                        actual_pkg = target_map.get(func, pkg)
                        add(actual_pkg, func)
                else:
                    # Package-only: add with empty func so the package is still watched
                    add(pkg, "")

    return result


def load_findings(registry_dir: str, target_map: dict[str, str]) -> list[FindingMeta]:
    """Load all findings from registry_dir and derive targets for each."""
    out: list[FindingMeta] = []
    for fname in sorted(os.listdir(registry_dir)):
        if not (fname.startswith("KFZ-") and fname.endswith(".json")):
            continue
        fpath = os.path.join(registry_dir, fname)
        with open(fpath) as fh:
            d = json.load(fh)
        targets = derive_finding_targets(d, target_map)
        fm = FindingMeta(
            id=d.get("id", fname[:-5]),
            title=d.get("title", ""),
            scope=d.get("scope", ""),
            module=d.get("module", ""),
            disposition=d.get("disposition", ""),
            targets=targets,
        )
        out.append(fm)
    return out


# ---------------------------------------------------------------------------
# Public-safe registry: closures + gate.d (no secrets, no private corpus)
# ---------------------------------------------------------------------------

_FUZZ_FUNC_RE = re.compile(r"^Fuzz[A-Za-z0-9_]+$")


def _read_tsv_rows(path: str, min_cols: int) -> list[list[str]]:
    rows: list[list[str]] = []
    with open(path) as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) < min_cols:
                raise RegistryError(
                    f"{path}:{n}: {len(cols)} column(s), need at least {min_cols}")
            rows.append(cols)
    return rows


def load_gate_overrides(gate_d: str) -> tuple[dict[str, str], list[tuple[str, str, str, str]]]:
    """Read scripts/fuzzing/finding-regate/gate.d/*.tsv (one row per file).

    Row: id <TAB> in|out <TAB> package <TAB> FuzzFunc|- <TAB> reason
    Returns ({opted_out_id: reason}, [(id, pkg, func, reason) opted in]).
    A row with no reason, a bad mode or (for `in`) a bad package/func is a
    RegistryError: a malformed opt-in/out must stop the gate, not be skipped.
    """
    outs: dict[str, str] = {}
    ins: list[tuple[str, str, str, str]] = []
    if not gate_d or not os.path.isdir(gate_d):
        return outs, ins
    for fname in sorted(os.listdir(gate_d)):
        if not fname.endswith(".tsv"):
            continue
        for cols in _read_tsv_rows(os.path.join(gate_d, fname), 5):
            fid, mode, pkg, func, reason = (c.strip() for c in cols[:5])
            if not fid or not reason:
                raise RegistryError(f"{fname}: id and reason are required")
            if mode == "out":
                outs[fid] = reason
            elif mode == "in":
                if not (pkg and _PKG_RE.match(pkg.removeprefix("./")) and _FUZZ_FUNC_RE.match(func)):
                    raise RegistryError(
                        f"{fname}: opt-in needs a repo-relative package and a Fuzz* func, "
                        f"got {pkg!r} {func!r}")
                ins.append((fid, pkg.removeprefix("./"), func, reason))
            else:
                raise RegistryError(f"{fname}: mode must be 'in' or 'out', got {mode!r}")
    return outs, ins


def load_public_findings(repo_root: str, gate_d: str = "") -> list[FindingMeta]:
    """Findings derivable from committed files only.

    Source 1: docs/security-closures.d/*.tsv rows whose proving test is a Fuzz*
    func (claim_id, ./pkg, FuzzFunc, ...): the closure's fuzz target is the
    re-fuzz target of that FINDING. Rows with an ordinary Test* proving test are
    already re-run by check-closures.sh and are not gated here.
    Source 2: gate.d opt-in rows add a target; opt-out rows drop a finding id.
    """
    closures_d = os.path.join(repo_root, "docs", "security-closures.d")
    if not os.path.isdir(closures_d):
        raise RegistryError(f"closures directory not found: {closures_d!r}")
    outs, ins = load_gate_overrides(gate_d)
    by_id: dict[str, FindingMeta] = {}

    def add(fid: str, title: str, pkg: str, func: str) -> None:
        fm = by_id.setdefault(fid, FindingMeta(
            id=fid, title=title, scope="first-party", module="keyorix",
            disposition="active"))
        if not any(t.pkg == pkg and t.func == func for t in fm.targets):
            fm.targets.append(Target(pkg=pkg, func=func))

    for fname in sorted(os.listdir(closures_d)):
        if not fname.endswith(".tsv"):
            continue
        for cols in _read_tsv_rows(os.path.join(closures_d, fname), 4):
            fid, pkg, test = cols[0].strip(), cols[1].strip(), cols[2].strip()
            if not _FUZZ_FUNC_RE.match(test):
                continue
            if not pkg.startswith("./"):
                raise RegistryError(f"{fname}: package {pkg!r} must start with ./")
            note = cols[6].strip() if len(cols) > 6 else ""
            add(fid, note[:80], pkg[2:], test)
    for fid, pkg, func, reason in ins:
        add(fid, reason[:80], pkg, func)
    for fid in outs:
        by_id.pop(fid, None)
    return list(by_id.values())


def parse_duration(text: str) -> float:
    """'60s' / '2m' / '1m30s' / '90' (seconds) -> seconds. Raises ValueError."""
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", text.strip())
    if m and any(m.groups()):
        h, mi, se = (int(g or 0) for g in m.groups())
        return float(h * 3600 + mi * 60 + se)
    if text.strip().isdigit():
        return float(text)
    raise ValueError(f"bad duration {text!r} (want e.g. 60s, 2m)")


# ---------------------------------------------------------------------------
# Diff → package mapping
# ---------------------------------------------------------------------------

def changed_packages(diff_names: list[str]) -> set[str]:
    """Convert a list of repo-relative changed file paths to package prefixes.

    "internal/connect/connector.go" → "internal/connect"
    "cli/cmd/secret.go" → "cli/cmd"

    Only .go files are considered; generated files (*_generated.go) are included
    since a generation change can still re-introduce a bug. A *_test.go file
    counts only when its name contains "fuzz" (it may edit a Fuzz* function or
    its oracle); other test files cannot change what a seed replay exercises,
    and in the 60-PR backtest they were 14 of the 30 triggers. Known limit: a
    Fuzz* function living in a test file not named *fuzz* is not noticed.
    """
    pkgs: set[str] = set()
    for name in diff_names:
        name = name.strip()
        if not name.endswith(".go"):
            continue
        if name.endswith("_test.go") and "fuzz" not in os.path.basename(name).lower():
            continue
        pkg = os.path.dirname(name)
        if pkg:
            pkgs.add(pkg)
    return pkgs


def git_diff_names(diff_range: str, repo_root: str) -> list[str]:
    """Run 'git diff --name-only <diff_range>' and return the lines."""
    result = subprocess.run(
        ["git", "diff", "--name-only", diff_range],
        capture_output=True, text=True, check=True,
        cwd=repo_root,
    )
    return [l for l in result.stdout.splitlines() if l]


def git_staged_names(repo_root: str) -> list[str]:
    """Return staged file names (for local testing)."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only"],
        capture_output=True, text=True, check=True,
        cwd=repo_root,
    )
    return [l for l in result.stdout.splitlines() if l]


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def _pkg_matches(changed: set[str], target_pkg: str) -> bool:
    """True if any changed package is the target package or a sub-package of it."""
    # Exact match or changed pkg starts with target_pkg/
    for cpkg in changed:
        if cpkg == target_pkg or cpkg.startswith(target_pkg + "/"):
            return True
    return False


def match_findings(
    findings: list[FindingMeta],
    changed_pkgs: set[str],
) -> list[FindingMeta]:
    """Return findings with at least one target package overlapping with changed_pkgs."""
    matched: list[FindingMeta] = []
    for fm in findings:
        if fm.disposition != "active":
            continue
        for t in fm.targets:
            if t.pkg and _pkg_matches(changed_pkgs, t.pkg):
                matched.append(fm)
                break
    return matched


# ---------------------------------------------------------------------------
# Seed-corpus discovery
# ---------------------------------------------------------------------------

def find_seeds(repo_root: str, func_name: str, pkg: str = "") -> list[str]:
    """Return seed file names (not full paths) in testdata/fuzz/<func_name>/.

    Searches from the repo root recursively: some packages have testdata/fuzz/ at
    different depths.  Returns relative-to-repo-root paths like
    "internal/connect/testdata/fuzz/FuzzAWSSMConnectorResponse/abc123def456".
    """
    seeds: list[str] = []
    if pkg:
        # The seeds `go test` replays for a func live in its own package; a
        # same-named func elsewhere must not be replayed here (and walking the
        # whole repo per target is slow).
        seed_dir = os.path.join(repo_root, pkg, "testdata", "fuzz", func_name)
        if os.path.isdir(seed_dir):
            for fname in sorted(os.listdir(seed_dir)):
                if os.path.isfile(os.path.join(seed_dir, fname)):
                    seeds.append(os.path.relpath(os.path.join(seed_dir, fname), repo_root))
        return seeds
    for dirpath, dirnames, filenames in os.walk(repo_root):
        # Skip hidden dirs and vendor
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != "vendor"]
        base = os.path.basename(dirpath)
        parent = os.path.basename(os.path.dirname(dirpath))
        if base == func_name and parent == "fuzz":
            for fname in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, fname), repo_root)
                seeds.append(rel)
    return seeds


def check_seed_exists(repo_root: str, seed_rel: str) -> bool:
    """Return True if the seed file exists on disk."""
    return os.path.isfile(os.path.join(repo_root, seed_rel))


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------

GoTestRunner = Callable[[list[str], str], tuple[int, str]]
"""(cmd_args, cwd) → (returncode, combined_output)"""


# The gate runs the PR's own code (tests and fuzz targets). Pass the toolchain
# environment through and nothing else, so no token or secret in the caller's
# environment is visible to that code.
_ENV_ALLOW = frozenset({
    "PATH", "HOME", "USER", "LANG", "TZ", "TMPDIR", "SHELL",
    "GOCACHE", "GOMODCACHE", "GOPATH", "GOROOT", "GOFLAGS", "GOTOOLCHAIN",
    "GOPROXY", "GONOSUMDB", "GONOSUMCHECK", "GOSUMDB", "GOPRIVATE", "GOWORK",
    "GOARCH", "GOOS", "CGO_ENABLED",
})


def _scrubbed_env(environ: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in environ.items()
           if k in _ENV_ALLOW or k.startswith("LC_")}
    env["GOMAXPROCS"] = "2"
    return env


def _default_runner(cmd: list[str], cwd: str) -> tuple[int, str]:
    # GOCACHE, GOMODCACHE and TMPDIR are the caller's business: go uses its own
    # defaults unless the calling environment sets them.
    env = _scrubbed_env(os.environ)
    # Lower the priority when nice exists; run unwrapped otherwise.
    prefix = ["nice", "-n", "10"] if shutil.which("nice") else []
    result = subprocess.run(
        prefix + cmd,
        capture_output=True, text=True,
        cwd=cwd, env=env,
    )
    return result.returncode, result.stdout + result.stderr


@dataclass
class Budget:
    """Wall-clock budget for one gate run. total_s == 0 means unlimited."""
    total_s: float = 0.0
    clock: Callable[[], float] = time.monotonic
    started: float = field(init=False, default=0.0)

    def __post_init__(self) -> None:
        self.started = self.clock()

    def remaining(self) -> float:
        if not self.total_s:
            return float("inf")
        return self.total_s - (self.clock() - self.started)


TIMEOUT_RC = 124
TIMEOUT_MSG = "timeout: killed at the wall-clock budget"


def make_runner(budget: Budget) -> GoTestRunner:
    """A runner that kills the whole process group when the budget runs out.

    go test starts the test binary and fuzz workers as children; killing only
    the direct child would leave them running past the cap.
    """
    def run(cmd: list[str], cwd: str) -> tuple[int, str]:
        prefix = ["nice", "-n", "10"] if shutil.which("nice") else []
        timeout = max(1.0, budget.remaining())
        proc = subprocess.Popen(
            prefix + cmd, cwd=cwd, env=_scrubbed_env(os.environ),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            start_new_session=True,
        )
        try:
            out, _ = proc.communicate(timeout=None if timeout == float("inf") else timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            out, _ = proc.communicate()
            return TIMEOUT_RC, (out or "") + f"\n{TIMEOUT_MSG}\n"
        return proc.returncode, out or ""
    return run


def _missing_pkg(target: Target, seed_name: str | None) -> RunResult:
    return RunResult(
        finding_id="", target=target, seed_name=seed_name, ok=False, output="",
        error_msg=f"package directory {target.pkg} not found: moved or deleted? "
                  "update the finding's package or opt it out in gate.d")


def replay_seed(
    target: Target,
    seed_rel: str,         # repo-relative path to the seed file
    repo_root: str,
    runner: GoTestRunner = _default_runner,
) -> RunResult:
    """Replay a single seed corpus entry with go test -run 'FuzzXxx/seedname'."""
    seed_name = os.path.basename(seed_rel)
    pkg_dir = os.path.join(repo_root, target.pkg)
    if not os.path.isdir(pkg_dir):
        return _missing_pkg(target, seed_name)
    run_flag = f"^{re.escape(target.func)}$/{re.escape(seed_name)}"
    cmd = ["go", "test", "-run", run_flag, "-v", "."]
    rc, out = runner(cmd, pkg_dir)
    # go test -run exits 0 with "no tests to run" when the pattern matches
    # nothing (renamed func, package without the target), so rc == 0 alone
    # would pass vacuously. Require the subtest's own PASS line.
    pass_line = re.compile(
        rf"^\s*--- PASS: {re.escape(target.func)}/{re.escape(seed_name)}(\s|$)",
        re.MULTILINE,
    )
    if rc == TIMEOUT_RC:
        ok, error_msg = False, TIMEOUT_MSG
    elif rc != 0:
        ok, error_msg = False, f"exit {rc}"
    elif not pass_line.search(out):
        ok = False
        error_msg = (
            f"exit 0 but no '--- PASS: {target.func}/{seed_name}' line in the "
            "output: the seed was not replayed (func renamed or removed?)"
        )
    else:
        ok, error_msg = True, ""
    return RunResult(
        finding_id="",
        target=target,
        seed_name=seed_name,
        ok=ok,
        output=out,
        error_msg=error_msg,
    )


def replay_seeds(
    target: Target,
    seed_rels: list[str],
    repo_root: str,
    runner: GoTestRunner = _default_runner,
) -> list[RunResult]:
    """Replay every committed seed of one func with ONE go test run.

    `go test -run '^FuzzXxx$'` runs each corpus entry as a subtest, so a func
    with 96 seeds costs one compile, not 96 (measured: 96 per-seed runs took
    ~265 s, the budget of the whole gate). Each seed still needs its own
    `--- PASS: FuzzXxx/<seed>` line; a seed with neither PASS nor FAIL line was
    not replayed and fails.
    """
    names = [os.path.basename(r) for r in seed_rels]
    pkg_dir = os.path.join(repo_root, target.pkg)
    if not os.path.isdir(pkg_dir):
        return [_missing_pkg(target, n) for n in names]
    rc, out = runner(["go", "test", "-run", f"^{re.escape(target.func)}$", "-v", "."], pkg_dir)
    results: list[RunResult] = []
    for name in names:
        def line(verb: str) -> bool:
            return bool(re.search(
                rf"^\s*--- {verb}: {re.escape(target.func)}/{re.escape(name)}(\s|$)",
                out, re.MULTILINE))
        if rc == TIMEOUT_RC:
            ok, msg = False, TIMEOUT_MSG
        elif line("FAIL"):
            ok, msg = False, f"exit {rc}"
        elif line("PASS") and rc == 0:
            ok, msg = True, ""
        elif rc != 0:
            ok, msg = False, f"exit {rc}"
        else:
            ok, msg = False, (
                f"exit 0 but no '--- PASS: {target.func}/{name}' line in the output: "
                "the seed was not replayed (func renamed or removed?)")
        results.append(RunResult("", target, name, ok, out, msg))
    return results


_NO_FUZZ_RE = re.compile(r"no fuzz tests to fuzz|no tests to run")

# error_msg of the row recorded for a package-only target: nothing was run.
UNCHECKED_MSG = "no fuzz func: package watched, nothing run (UNCHECKED)"


def run_burst(
    target: Target,
    fuzztime: str,         # e.g. "60s"
    repo_root: str,
    runner: GoTestRunner = _default_runner,
) -> RunResult:
    """Run a fuzz burst: go test -fuzz=FuzzXxx -fuzztime=N ./pkg."""
    pkg_dir = os.path.join(repo_root, target.pkg)
    if not os.path.isdir(pkg_dir):
        return _missing_pkg(target, None)
    cmd = [
        "go", "test",
        # -run=^$: without it go test first runs every unit test of the package
        # (minutes in internal/core) before the fuzz burst starts.
        "-run=^$",
        f"-fuzz=^{target.func}$",
        f"-fuzztime={fuzztime}",
        "-parallel=2",
        ".",
    ]
    rc, out = runner(cmd, pkg_dir)
    # go test -fuzz exits 0 when time expires normally and non-zero if a crash
    # is found. It also exits 0 with "no fuzz tests to fuzz" when the func does
    # not exist (renamed or deleted), which would pass vacuously.
    if rc == TIMEOUT_RC:
        ok, error_msg = False, TIMEOUT_MSG
    elif rc != 0:
        ok, error_msg = False, f"exit {rc}"
    elif _NO_FUZZ_RE.search(out):
        ok = False
        error_msg = (
            f"exit 0 but {target.func} did not run ('no fuzz tests to fuzz' / "
            "'no tests to run'): func renamed or removed?"
        )
    else:
        ok, error_msg = True, ""
    return RunResult(
        finding_id="",
        target=target,
        seed_name=None,
        ok=ok,
        output=out,
        error_msg=error_msg,
    )


# ---------------------------------------------------------------------------
# Public entry point (used by regate.py)
# ---------------------------------------------------------------------------

BUDGET_MSG = "not run: wall-clock budget exhausted (NOT a pass)"
MIN_BURST_S = 10.0        # a shorter burst proves nothing: skip it loudly instead
BURST_OVERHEAD_S = 20.0   # compile + fuzz-worker start-up per burst


@dataclass
class GateConfig:
    registry_dir: str
    targets_d: str
    repo_root: str
    fuzztime: str = "60s"
    runner: GoTestRunner = _default_runner
    # If non-empty, only run these finding IDs (for --id filtering)
    only_ids: list[str] = field(default_factory=list)
    # If True, skip the burst step (replay only)
    no_burst: bool = False
    # If True, skip the replay step (burst only)
    no_replay: bool = False
    # If True, only match findings; execute nothing (rows stays empty)
    dry_run: bool = False
    # Wall-clock cap shared by every step; the default is unlimited so library
    # callers keep the old behaviour, regate.py sets 300 s.
    budget: Budget = field(default_factory=Budget)
    # Extra findings (public registry): used in addition to registry_dir, and
    # registry_dir may be "" when these are given.
    extra_findings: list[FindingMeta] = field(default_factory=list)
    # gate.d opt-out ids apply to the private registry too.
    opted_out: dict[str, str] = field(default_factory=dict)


@dataclass
class GateOutput:
    matched_findings: list[FindingMeta]
    rows: list[RunResult]
    # (pkg, func) -> finding ids that share the one run (run once, reported per id)
    shared: dict[tuple[str, str], list[str]] = field(default_factory=dict)


class RegistryError(Exception):
    pass


class ReproMissingError(Exception):
    """Raised when a registered seed file cannot be found on disk."""

    def __init__(self, finding_id: str, seed_path: str) -> None:
        self.finding_id = finding_id
        self.seed_path = seed_path
        super().__init__(
            f"Seed file for {finding_id} not found: {seed_path}\n"
            "The finding is registered with this seed but it is not committed in\n"
            "testdata/fuzz/. Add it as a regression seed or remove the reference."
        )


def burst_seconds(fuzz_s: float, remaining_s: float, targets_left: int) -> float | None:
    """Seconds one burst may run, or None when it cannot meaningfully run.

    The remaining budget is shared evenly by the bursts still to run, less the
    per-burst compile/start-up overhead. Used by run_gate and by backtest.py so
    the backtest predicts what the gate does.
    """
    eff = min(fuzz_s, remaining_s / max(1, targets_left) - BURST_OVERHEAD_S)
    return None if eff < min(fuzz_s, MIN_BURST_S) else eff


def load_closure_packages(repo_root: str) -> set[str]:
    """Packages with any closure row (fuzz or not): the 'FINDING history' paths."""
    closures_d = os.path.join(repo_root, "docs", "security-closures.d")
    pkgs: set[str] = set()
    if not os.path.isdir(closures_d):
        return pkgs
    for fname in sorted(os.listdir(closures_d)):
        if fname.endswith(".tsv"):
            for cols in _read_tsv_rows(os.path.join(closures_d, fname), 4):
                if cols[1].strip().startswith("./"):
                    pkgs.add(cols[1].strip()[2:])
    return pkgs


def _budget_row(t: Target, seed: str | None) -> RunResult:
    return RunResult(finding_id="", target=t, seed_name=seed, ok=False,
                     output="", error_msg=BUDGET_MSG)


def run_gate(
    diff_names: list[str],
    cfg: GateConfig,
    registered_seeds: dict[str, list[str]] | None = None,
) -> GateOutput:
    """Run the full gate for the given diff.

    registered_seeds maps finding_id → list of seed file names (repo-relative).
    If provided, missing seed files raise ReproMissingError.  If None, seeds are
    discovered from the filesystem only.

    Every (package, func) is run once however many findings share it; the row is
    reported for each finding. Replays run before bursts, so a short budget
    drops burst time, never the deterministic replay.

    Returns GateOutput with the results.  The caller decides exit code.
    """
    findings: list[FindingMeta] = []
    if cfg.registry_dir:
        if not os.path.isdir(cfg.registry_dir):
            raise RegistryError(f"Registry directory not found: {cfg.registry_dir!r}")
    elif not cfg.extra_findings:
        raise RegistryError("no registry: pass a registry directory or the public registry")
    if not os.path.isdir(cfg.targets_d):
        raise RegistryError(f"targets.d directory not found: {cfg.targets_d!r}")

    target_map = load_target_map(cfg.targets_d)
    if cfg.registry_dir:
        findings = load_findings(cfg.registry_dir, target_map)
    findings = [f for f in findings if f.id not in cfg.opted_out] + list(cfg.extra_findings)

    if cfg.only_ids:
        id_set = set(cfg.only_ids)
        findings = [f for f in findings if f.id in id_set]

    changed_pkgs = changed_packages(diff_names)
    matched = match_findings(findings, changed_pkgs)

    rows: list[RunResult] = []
    shared: dict[tuple[str, str], list[str]] = {}
    for fm in matched:
        for t in fm.targets:
            if t.func and fm.id not in shared.setdefault((t.pkg, t.func), []):
                shared[(t.pkg, t.func)].append(fm.id)

    if cfg.dry_run:
        return GateOutput(matched_findings=matched, rows=rows, shared=shared)

    # Phase 1: package-only rows and seed replays (cheap, deterministic).
    replay_cache: dict[tuple[str, str, str], RunResult] = {}
    for fm in matched:
        for t in fm.targets:
            if not t.func:
                # Package-only match: cannot run fuzz target, note it
                rows.append(RunResult(
                    finding_id=fm.id, target=t, seed_name=None, ok=True,
                    output="", error_msg=UNCHECKED_MSG))
                continue
            if cfg.no_replay:
                continue
            if registered_seeds is not None:
                seeds = registered_seeds.get(fm.id, [])
                for seed_rel in seeds:
                    if not check_seed_exists(cfg.repo_root, seed_rel):
                        raise ReproMissingError(fm.id, seed_rel)
            else:
                seeds = find_seeds(cfg.repo_root, t.func, t.pkg)
            todo = [r for r in seeds if (t.pkg, t.func, r) not in replay_cache]
            if todo:
                if cfg.budget.remaining() <= 0:
                    batch = [_budget_row(t, os.path.basename(r)) for r in todo]
                else:
                    batch = replay_seeds(t, todo, cfg.repo_root, cfg.runner)
                for r, res in zip(todo, batch):
                    replay_cache[(t.pkg, t.func, r)] = res
            for seed_rel in seeds:
                src = replay_cache[(t.pkg, t.func, seed_rel)]
                rows.append(RunResult(fm.id, t, src.seed_name, src.ok, src.output, src.error_msg))

    # Phase 2: one burst per unique target, sharing what is left of the budget.
    if not cfg.no_burst:
        fuzz_s = parse_duration(cfg.fuzztime)
        unique = list(shared)
        burst_cache: dict[tuple[str, str], RunResult] = {}
        for n, (pkg, func) in enumerate(unique):
            t = Target(pkg=pkg, func=func)
            left = len(unique) - n
            rem = cfg.budget.remaining()
            eff = burst_seconds(fuzz_s, rem, left)
            if eff is None:
                burst_cache[(pkg, func)] = _budget_row(t, None)
                continue
            burst_cache[(pkg, func)] = run_burst(t, f"{int(eff)}s", cfg.repo_root, cfg.runner)
        for fm in matched:
            for t in fm.targets:
                if t.func:
                    src = burst_cache[(t.pkg, t.func)]
                    rows.append(RunResult(fm.id, t, None, src.ok, src.output, src.error_msg))

    return GateOutput(matched_findings=matched, rows=rows, shared=shared)
