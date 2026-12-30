#!/usr/bin/env python3
"""Check the shared credential rules in .gitleaks.toml against known samples.

Each sample in scripts/ci/testdata/gitleaks-samples.txt is written to its own
directory, one gitleaks run scans them all, and every sample must produce exactly
the expected shared-rule findings (positive) or none of them (negative).
Placeholders are filled at run time, so the samples file itself holds no
credential-shaped value. Exit 0 when all samples behave, 1 otherwise.

Usage: scripts/ci/gitleaks-samples.py [--config .gitleaks.toml]
                                      [--samples scripts/ci/testdata/gitleaks-samples.txt]
                                      [--gitleaks gitleaks]
"""
import argparse
import json
import os
import re
import secrets
import string
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def shared_rule_ids(config_text):
    """Rule ids declared between the shared-rules markers of the config."""
    m = re.search(r"--- Shared credential rules.*?--- end shared rules", config_text, re.S)
    if not m:
        sys.exit("gitleaks-samples: shared-rules block not found in the config")
    return set(re.findall(r'^id = "([^"]+)"', m.group(0), re.M))


def fresh_password():
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(20))


def load_samples(path):
    samples = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 3:
                sys.exit("gitleaks-samples: %s:%d: want 3 tab-separated fields" % (path, n))
            expect, rel, content = parts
            want = set() if expect == "-" else set(expect.split(","))
            samples.append((n, want, rel, content))
    return samples


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(ROOT, ".gitleaks.toml"))
    ap.add_argument("--samples", default=os.path.join(HERE, "testdata", "gitleaks-samples.txt"))
    ap.add_argument("--gitleaks", default="gitleaks")
    args = ap.parse_args()

    with open(args.config, encoding="utf-8") as f:
        ours = shared_rule_ids(f.read())
    samples = load_samples(args.samples)
    unknown = set().union(*(w for _, w, _, _ in samples)) - ours
    if unknown:
        sys.exit("gitleaks-samples: samples name unknown rule ids: %s" % ", ".join(sorted(unknown)))

    with tempfile.TemporaryDirectory(prefix="gitleaks-samples-") as tmp:
        tree = os.path.join(tmp, "tree")
        for n, _, rel, content in samples:
            body = content.replace("\\n", "\n").replace("__PW__", fresh_password())
            body = body.replace("__BEGIN_PK__", "-----BEGIN " + "PRIVATE KEY-----")
            dest = os.path.join(tree, "s%03d" % n, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8") as f:
                f.write(body + "\n")
        # Both modes CI and the push gate use: files on disk, and added lines of a commit.
        results = {}
        for mode in ("dir", "git"):
            report = os.path.join(tmp, mode + ".json")
            cmd = [args.gitleaks, mode, tree, "--config", args.config, "--redact", "--no-banner",
                   "--exit-code", "0", "--report-format", "json", "--report-path", report]
            if mode == "git":
                git(tree, "init", "-q")
                git(tree, "add", "-A")
                git(tree, "-c", "user.name=samples", "-c", "user.email=samples@example.invalid",
                    "commit", "-q", "--no-gpg-sign", "-m", "samples")
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode != 0:
                sys.stderr.write(proc.stderr)
                sys.exit("gitleaks-samples: gitleaks %s failed (exit %d)" % (mode, proc.returncode))
            with open(report, encoding="utf-8") as f:
                results[mode] = parse(json.load(f) or [], tree, ours)

    bad = 0
    for mode, got in results.items():
        for n, want, rel, _ in samples:
            have = got.get(n, set())
            if have != want:
                bad += 1
                print("FAIL %s line %d %s: want %s, got %s" % (
                    mode, n, rel, ",".join(sorted(want)) or "-", ",".join(sorted(have)) or "-"))
    pos = sum(1 for s in samples if s[1])
    print("gitleaks-samples: %d samples (%d positive, %d negative) x 2 modes, %d failed" % (
        len(samples), pos, len(samples) - pos, bad))
    return 1 if bad else 0


def git(cwd, *argv):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", *argv], cwd=cwd, env=env, check=True)


def parse(findings, tree, ours):
    """Shared-rule ids per sample number (the sNNN directory a finding sits in)."""
    got = {}
    for fd in findings:
        rel = fd["File"]
        if os.path.isabs(rel):
            rel = os.path.relpath(rel, tree)
        key = int(rel.split("/", 1)[0][1:])
        if fd["RuleID"] in ours:
            got.setdefault(key, set()).add(fd["RuleID"])
    return got


if __name__ == "__main__":
    sys.exit(main())
