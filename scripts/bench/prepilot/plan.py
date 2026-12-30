#!/usr/bin/env python3
"""plan.py: write the interleaved cell plan of the pre-pilot measurement kit.

Usage: plan.py OUT_PLAN_TSV   (parameters come from the environment, set by run.sh)

Order: questions one after the other (pg first: it is the one needed first);
inside a question, repetition by repetition, workload by workload, client count
by client count, every arm once in an order shuffled per block with a fixed
seed. So the arms of one comparison always run next to each other in time, and
slow drift (table growth, page cache, thermal) hits every arm alike.

Arms are data, defined here. Each arm is one server config; nothing else
differs between arms of a question. "aa" is a second copy of the baseline
config: the A/A control that measures the noise.
"""
import os
import random
import sys

ARMS = {
    # name: storage.database settings written into the server config
    "pg": [
        ("base", {"max_open_conns": 25, "native_read_pool_max": 8}),
        ("aa", {"max_open_conns": 25, "native_read_pool_max": 8}),
        ("req5", {"max_open_conns": 5, "native_read_pool_max": 8}),
        ("req10", {"max_open_conns": 10, "native_read_pool_max": 8}),
        ("req15", {"max_open_conns": 15, "native_read_pool_max": 8}),
        # native 16 needs a request pool >= 16 (the server caps native at the
        # request pool, factory_postgres.go), so it is tested against 25.
        ("native16", {"max_open_conns": 25, "native_read_pool_max": 16}),
    ],
    "sqlite": [
        ("base", {"fdatasync": False}),
        ("aa", {"fdatasync": False}),
        ("fdatasync", {"fdatasync": True}),
    ],
}


def env_list(name, default):
    return os.environ.get(name, default).split()


def main():
    out = sys.argv[1]
    questions = env_list("QUESTIONS", "pg sqlite")
    reps = int(os.environ.get("REPS", "5"))
    workloads = env_list("WORKLOADS", "read write mixed")
    seed = int(os.environ.get("SEED", "1"))
    only_arms = set(env_list("ARMS", ""))
    rng = random.Random(seed)
    rows = []
    for q in questions:
        if q not in ARMS:
            sys.exit(f"plan.py: unknown question {q!r} (known: {' '.join(ARMS)})")
        clients = env_list(f"{q.upper()}_CLIENTS", os.environ.get("CLIENTS", "10 50 200"))
        arms = [a for a, _ in ARMS[q] if not only_arms or a in only_arms or a in ("base", "aa")]
        for rep in range(1, reps + 1):
            for wl in workloads:
                for c in clients:
                    order = arms[:]
                    rng.shuffle(order)
                    for arm in order:
                        rows.append((q, arm, wl, c, rep))
    with open(out + ".tmp", "w") as f:
        f.write("cell\tquestion\tarm\tworkload\tclients\trep\n")
        for i, (q, arm, wl, c, rep) in enumerate(rows, 1):
            f.write(f"{i:04d}\t{q}\t{arm}\t{wl}\t{c}\t{rep}\n")
    os.replace(out + ".tmp", out)
    print(f"plan: {len(rows)} cells -> {out}", file=sys.stderr)


def arm_settings(question, arm):
    for name, settings in ARMS[question]:
        if name == arm:
            return settings
    raise KeyError(f"{question}/{arm}")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--arm":
        # plan.py --arm QUESTION ARM: print the arm's settings as YAML lines
        for k, v in arm_settings(sys.argv[2], sys.argv[3]).items():
            print(f"    {k}: {str(v).lower() if isinstance(v, bool) else v}")
    else:
        main()
