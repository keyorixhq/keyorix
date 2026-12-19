#!/usr/bin/env python3
"""Extract a bounded, deterministic trace set from TLC state-graph dumps of the
owed-audit model (docs/formal/owed-audit). Called by scripts/fuzz/tla-traces.sh;
see docs/fuzzing/tla-conformance.md.

Input: one or more `NAME=PATH.dot` dumps written by `tlc2.TLC -dump dot,actionlabels`.
Output (stdout): JSON with a state table and, per configuration,
  - for every ordered pair of consecutive actions (A, B) that occurs in the state
    graph, one shortest path from the initial state ending in A then B;
  - WALKS random walks of at most WALK_LEN steps (random.Random(SEED)).
Edge labels carry the action name only; the parameter (request index or backfill
replica) is recovered by diffing the two states. Stuttering steps (Done) are dropped.
"""
import json
import random
import re
import sys
from collections import deque

SEED = 20261219
WALKS = 24
WALK_LEN = 12
# Variables kept in the exported states. effLog and the ghosts (unqueued,
# windowLost) are not observable in the real system and are left out.
KEEP = ["auditUp", "pendingUp", "flips", "crashes", "pc", "applied", "inForce", "chain",
        "pending", "nextId", "sink", "lostLogged", "riskLogged", "bgDegraded", "bgSettled", "wk"]
REQ_ACTIONS = {"CommitOwed", "QueueLate", "Evict", "SettleRow", "WidenOrWrite",
               "CommitRemainder", "MixedWhole", "BreakGlass", "Retry"}
WORKER_ACTIONS = {"List", "Write", "Claim"}


def log(msg):
    print("tla-traces: " + msg, file=sys.stderr)


class Parser:
    """Recursive-descent parser for the TLC value syntax that appears in the dump."""

    TOKEN = re.compile(r'\s*(<<|>>|\|->|:>|@@|"(?:[^"\\]|\\.)*"|-?\d+|[A-Za-z_][A-Za-z0-9_]*|[\[\]{}(),])')

    def __init__(self, text):
        self.toks = self.TOKEN.findall(text)
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self, want=None):
        t = self.toks[self.i]
        if want is not None and t != want:
            raise ValueError("expected %r, got %r at token %d" % (want, t, self.i))
        self.i += 1
        return t

    def items(self, close):
        out = []
        while self.peek() != close:
            out.append(self.value())
            if self.peek() == ",":
                self.take(",")
        self.take(close)
        return out

    def value(self):
        t = self.take()
        if t == "<<":
            return self.items(">>")
        if t == "{":
            return sorted(self.items("}"), key=json.dumps)
        if t == "[":
            rec = {}
            while self.peek() != "]":
                k = self.take()
                self.take("|->")
                rec[k] = self.value()
                if self.peek() == ",":
                    self.take(",")
            self.take("]")
            return rec
        if t == "(":  # a function over model values: ( w1 :> v @@ w2 :> v )
            fn = {}
            while self.peek() != ")":
                k = self.take()
                self.take(":>")
                fn[k] = self.value()
                if self.peek() == "@@":
                    self.take("@@")
            self.take(")")
            return fn
        if t.startswith('"'):
            return json.loads(t)
        if t in ("TRUE", "FALSE"):
            return t == "TRUE"
        if re.fullmatch(r"-?\d+", t):
            return int(t)
        return t  # a model value


def parse_state(label):
    text = label.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
    state = {}
    for part in re.split(r"(?m)^/\\ ", text):
        part = part.strip()
        if not part:
            continue
        name, _, val = part.partition(" = ")
        state[name] = Parser(val).value()
    pend = sorted(state["pending"], key=lambda e: e["id"])
    state["pending"] = pend
    return {k: state[k] for k in KEEP}


def compact(st):
    """A state as a positional array in KEEP order (the header's "vars"); a row is
    [r, i], a pending record [id, r, i, bg], a sink entry [r, i, pid], a replica
    [st, id, r, i, bg] in replica-name order. The chain keeps its rows only: its
    links are checked on the real chain by VerifyAuditChain."""
    rec = lambda e: [e["id"], e["row"][0], e["row"][1], e["bg"]]
    out = []
    for k in KEEP:
        v = st[k]
        if k == "chain":
            v = [e["row"] for e in v]
        elif k == "pending":
            v = [rec(e) for e in v]
        elif k == "sink":
            v = [[[e["row"][0], e["row"][1], e["pid"]] for e in q] for q in v]
        elif k == "wk":
            v = [[v[w]["st"]] + rec(v[w]["rec"]) for w in sorted(v)]
        out.append(v)
    return out


NODE = re.compile(r'^(-?\d+) \[label="(.*)"(,style = filled)?\];?$')
EDGE = re.compile(r'^(-?\d+) -> (-?\d+) \[label="([A-Za-z]+)"')


def load(path):
    nodes, edges, inits = {}, [], []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            m = EDGE.match(line)
            if m:
                edges.append((m.group(1), m.group(2), m.group(3)))
                continue
            m = NODE.match(line)
            if m:
                nodes[m.group(1)] = parse_state(m.group(2))
                if m.group(3):
                    inits.append(m.group(1))
    return nodes, edges, inits


def param(label, s, t):
    """The request index (1-based) or replica name an action acted on."""
    if label in REQ_ACTIONS:
        hit = [i + 1 for i in range(len(s["pc"]))
               if any(s[v][i] != t[v][i] for v in ("pc", "sink", "applied", "inForce"))]
    elif label in WORKER_ACTIONS:
        hit = sorted(w for w in s["wk"] if s["wk"][w] != t["wk"][w])
    else:
        return label
    if len(hit) != 1:
        raise ValueError("cannot tell which process %s acted on: %r" % (label, hit))
    return "%s(%s)" % (label, hit[0])


def extract(name, path, table, index):
    nodes, raw, inits = load(path)
    if len(inits) != 1:
        raise ValueError("%s: expected one initial state, found %d" % (path, len(inits)))
    adj = {}
    for src, dst, label in raw:
        if src == dst:
            continue  # Done (stutter)
        adj.setdefault(src, []).append((param(label, nodes[src], nodes[dst]), dst))
    # Node ids are TLC fingerprints, which change with TLC's fingerprint seed: every
    # tie is broken by the state's content instead, so the output is deterministic.
    key = {n: json.dumps(v, sort_keys=True) for n, v in nodes.items()}
    for src in adj:
        adj[src].sort(key=lambda e: (e[0], key[e[1]]))
    init = inits[0]
    dist, parent = {init: 0}, {init: None}
    queue = deque([init])
    while queue:
        s = queue.popleft()
        for act, t in adj.get(s, []):
            if t not in dist:
                dist[t], parent[t] = dist[s] + 1, (s, act)
                queue.append(t)

    def path_to(s):
        steps = []
        while parent[s] is not None:
            p, act = parent[s]
            steps.append((act, s))
            s = p
        return steps[::-1]

    def sid(node):
        key = json.dumps(nodes[node], sort_keys=True, separators=(",", ":"))
        if key not in index:
            index[key] = len(table)
            table.append(compact(nodes[node]))
        return index[key]

    best = {}
    for s in sorted(dist, key=lambda n: (dist[n], key[n])):
        for a, t in adj.get(s, []):
            for b, u in adj.get(t, []):
                if (a, b) not in best or dist[s] + 2 < best[(a, b)][0]:
                    best[(a, b)] = (dist[s] + 2, s, a, t, b, u)
    seqs = []
    for (a, b) in sorted(best):
        _, s, _, t, _, u = best[(a, b)]
        seqs.append(("pair %s ; %s" % (a, b), path_to(s) + [(a, t), (b, u)]))
    rng = random.Random(SEED)
    for k in range(WALKS):
        cur, steps = init, []
        while len(steps) < WALK_LEN and adj.get(cur):
            act, cur = rng.choice(adj[cur])
            steps.append((act, cur))
        seqs.append(("walk %d" % k, steps))
    seen, traces = set(), []
    for label, steps in seqs:
        key = tuple(a for a, _ in steps)
        if key in seen:
            continue
        seen.add(key)
        traces.append({"name": label, "init": sid(init), "steps": [[a, sid(n)] for a, n in steps]})
    log("%s: %d states, %d edges, %d action pairs, %d traces" % (name, len(nodes), len(raw), len(best), len(traces)))
    return traces


def main(argv):
    header, args = {}, []
    for a in argv:
        if a.startswith("--"):
            k, _, v = a[2:].partition("=")
            header[k] = v
        else:
            args.append(a)
    table, index, configs = [], {}, []
    for arg in args:
        name, _, path = arg.partition("=")
        configs.append({"config": name, "traces": extract(name, path, table, index)})
    header.update({"vars": KEEP, "seed": SEED, "walks": WALKS, "walk_len": WALK_LEN,
                   "generator": "scripts/fuzz/tla-traces.sh"})
    out = {"header": header, "states": table, "configs": configs}
    json.dump(out, sys.stdout, separators=(",", ":"), sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1:])
