#!/usr/bin/env python3
"""summarize.py: per-lever decision table for the pre-pilot measurement kit.

Usage: summarize.py OUT_DIR   writes OUT_DIR/summary.md and OUT_DIR/summary.tsv

Reads OUT_DIR/raw/*.json (one per cell, from kxbench load). Stdlib only.

Method (README.md, "Decision rule"):
- Pairing: arm and baseline of the same (workload, clients, rep) ran next to
  each other in time, so each repetition gives one ratio arm/base. The block
  value is the median of those ratios over the repetitions.
- A/A noise of a question: the largest |median(aa/base) - 1| over all its
  (workload, clients) blocks, for throughput and for p99 separately.
- A block QUALIFIES when throughput gain > 5 % and > the throughput noise,
  with p99 not worse (p99 ratio - 1 <= the p99 noise) and no error excess.
- A block REGRESSES when throughput falls by more than max(5 %, noise), or
  p99 rises by more than max(5 %, p99 noise), or it has an error excess:
  errors > 1 % AND the paired excess over the baseline (median of arm - base
  error rate over the repetitions) > max(1 %, the A/A error noise). Errors
  the baseline has as well (BENCH-429-1: 429s from the server itself) are
  shown in the base row and do not count against an arm.
- Lever verdict: ADOPT when at least one block qualifies and none regresses;
  otherwise KEEP the current default. Among several adoptable pool sizes
  the one with the largest median gain wins.
"""
import glob
import json
import os
import statistics as st
import sys
from collections import defaultdict

MIN_GAIN = 0.05
MAX_ERR = 0.01


def med(xs):
    return st.median(xs) if xs else float("nan")


def main():
    out = sys.argv[1]
    cells = []
    for p in sorted(glob.glob(os.path.join(out, "raw", "*.json"))):
        with open(p) as f:
            d = json.load(f)
        lab = d["labels"]
        d["q"], d["arm"], d["rep"] = lab["question"], lab["arm"], int(lab["rep"])
        d["err_rate"] = d["errors"] / d["requests"] if d["requests"] else 1.0
        cells.append(d)
    if not cells:
        sys.exit("summarize.py: no cell results in raw/")

    # idx[q][(wl, c)][arm][rep] = cell
    idx = defaultdict(lambda: defaultdict(lambda: defaultdict(dict)))
    for d in cells:
        idx[d["q"]][(d["workload"], d["clients"])][d["arm"]][d["rep"]] = d

    tsv = ["question\tworkload\tclients\tarm\treps\tthroughput_rps\tp50_ms\tp95_ms\tp99_ms\terr_pct\ttp_ratio\tp99_ratio\tblock"]
    md = ["# Pre-pilot measurement summary", ""]
    env = os.path.join(out, "logs", "env.txt")
    if os.path.exists(env):
        md += ["Run record (logs/env.txt, first entry):", "", "```"]
        with open(env) as f:
            md += [ln.rstrip() for ln in f.readlines()[:12]]
        md += ["```", ""]

    for q in sorted(idx):
        blocks = idx[q]

        def ratios(blk, arm, key):
            base = blocks[blk].get("base", {})
            other = blocks[blk].get(arm, {})
            return [other[r][key] / base[r][key] for r in other if r in base and base[r][key] > 0]

        tp_noise = max((abs(med(ratios(b, "aa", "throughput_rps")) - 1) for b in blocks if ratios(b, "aa", "throughput_rps")), default=float("nan"))
        p99_noise = max((abs(med(ratios(b, "aa", "p99_ms")) - 1) for b in blocks if ratios(b, "aa", "p99_ms")), default=float("nan"))

        def err_excess(blk, arm):
            base = blocks[blk].get("base", {})
            other = blocks[blk].get(arm, {})
            return med([other[r]["err_rate"] - base[r]["err_rate"] for r in other if r in base])

        err_noise = max((abs(err_excess(b, "aa")) for b in blocks if blocks[b].get("aa")), default=0.0)
        arms = sorted({a for b in blocks.values() for a in b} - {"base", "aa"})
        md += [f"## Question `{q}`", "",
               f"A/A noise (largest |aa/base - 1| over the blocks): throughput {tp_noise*100:.1f} %, p99 {p99_noise*100:.1f} %, "
               f"error rate {err_noise*100:.2f} points.", ""]
        if tp_noise != tp_noise or tp_noise > 0.10:
            md += [f"**Warning:** A/A noise is {tp_noise*100:.1f} %: the machine is too noisy (or too few repetitions) for a 5 % decision; treat every verdict below as KEEP.", ""]

        verdicts = {}
        md += ["| arm | workload | clients | reps | rps (median) | p50 | p95 | p99 | err % | rps vs base | p99 vs base | block |",
               "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for blk in sorted(blocks, key=lambda b: (b[0], int(b[1]))):
            wl, c = blk
            for arm in ["base", "aa"] + arms:
                reps = blocks[blk].get(arm, {})
                if not reps:
                    continue
                vals = list(reps.values())
                tp = med([v["throughput_rps"] for v in vals])
                p50 = med([v["p50_ms"] for v in vals])
                p95 = med([v["p95_ms"] for v in vals])
                p99 = med([v["p99_ms"] for v in vals])
                err = max(v["err_rate"] for v in vals)
                tpr = med(ratios(blk, arm, "throughput_rps")) if arm != "base" else 1.0
                p99r = med(ratios(blk, arm, "p99_ms")) if arm != "base" else 1.0
                state = ""
                if arm not in ("base", "aa"):
                    gain, p99d = tpr - 1, p99r - 1
                    excess = err_excess(blk, arm)
                    bad_err = err > MAX_ERR and not excess <= max(MAX_ERR, err_noise)  # nan (no pairs) counts as bad
                    if bad_err or gain < -max(MIN_GAIN, tp_noise) or p99d > max(MIN_GAIN, p99_noise):
                        state = "REGRESSES"
                    elif gain > MIN_GAIN and gain > tp_noise and p99d <= p99_noise:
                        state = "QUALIFIES"
                    else:
                        state = "neutral"
                    verdicts.setdefault(arm, []).append((state, gain))
                md.append(f"| {arm} | {wl} | {c} | {len(vals)} | {tp:.1f} | {p50:.2f} | {p95:.2f} | {p99:.2f} | {err*100:.2f} | {tpr:.3f} | {p99r:.3f} | {state} |")
                tsv.append(f"{q}\t{wl}\t{c}\t{arm}\t{len(vals)}\t{tp:.2f}\t{p50:.3f}\t{p95:.3f}\t{p99:.3f}\t{err*100:.3f}\t{tpr:.4f}\t{p99r:.4f}\t{state}")
        md += ["", "### Verdicts", ""]
        adoptable = []
        for arm in arms:
            states = [s for s, _ in verdicts.get(arm, [])]
            gains = [g for _, g in verdicts.get(arm, [])]
            noisy = tp_noise != tp_noise or tp_noise > 0.10
            if not noisy and "QUALIFIES" in states and "REGRESSES" not in states:
                v = "ADOPT"
                adoptable.append((med(gains), arm))
            else:
                v = "KEEP default"
            md.append(f"- `{arm}`: **{v}** (blocks: {states.count('QUALIFIES')} qualify, {states.count('REGRESSES')} regress, "
                      f"{states.count('neutral')} neutral; median throughput change {med(gains)*100:+.1f} %)")
        if q == "pg":
            req = [a for g, a in sorted(adoptable, reverse=True) if a.startswith("req")]
            md.append(f"- Request pool: {'change 25 -> ' + req[0][3:] if req else 'keep 25'}.")
            md.append(f"- Native read pool: {'change 8 -> 16' if any(a == 'native16' for _, a in adoptable) else 'keep 8'}.")
        if q == "sqlite":
            md.append("- fdatasync: speed only. The default is on since ADR-112 amendment 2026-12-31 (speed plus power-cut evidence); a slower fdatasync arm here is a reason to set fdatasync: false on this storage, not to change the default.")
        md.append("")

    with open(os.path.join(out, "summary.tsv"), "w") as f:
        f.write("\n".join(tsv) + "\n")
    with open(os.path.join(out, "summary.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
