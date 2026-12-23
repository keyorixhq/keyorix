#!/usr/bin/env python3
"""SMT encoding of the authorisation decision functions specified in SPEC.md (SMT-DECISION-1).

Three uses (README.md):
  witnesses   solver-chosen requests at every decision boundary of the SPEC, with the
              SPEC verdict, written as JSON for the Go replay tests (no z3 in CI);
  properties  universal properties P-a..P-d, each checked as UNSAT of its negation;
  examples    the concrete cases the ADRs and invariants state, checked on the encoding.

The encoding follows SPEC.md rule by rule (rule ids in the comments); it was not derived
from the Go code. Python standard library only; z3 on PATH; SMT-LIB 2.6.
"""

import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys


class SolverError(Exception):
    pass


def smt_str(s):
    return '"' + s.replace('"', '""') + '"'


def run(lines, getv=()):
    """Run one query; return ("sat"|"unsat", {name: python value})."""
    if shutil.which("z3") is None:
        raise SolverError("z3 not on PATH")
    smt = "\n".join(["(set-option :produce-models true)"] + list(lines) + ["(check-sat)"])
    if getv:
        smt += "\n(get-value (%s))" % " ".join(getv)
    proc = subprocess.run(["z3", "-in", "-T:120"], input=smt + "\n", capture_output=True, text=True, check=False)  # noqa: S603,S607
    out = proc.stdout.strip()
    status = out.split("\n", 1)[0].strip()
    if status not in ("sat", "unsat"):
        raise SolverError("z3 said %r (stderr %r)" % (out[:300], proc.stderr[:300]))
    vals = {}
    for m in re.finditer(r'\((\w+) ("(?:[^"]|"")*"|#x[0-9a-f]+|-?\d+|\(- \d+\)|true|false)\)', out):
        v = m.group(2)
        if v.startswith('"'):
            v = v[1:-1].replace('""', '"')
        elif v.startswith("#x"):
            v = int(v[2:], 16)
        elif v in ("true", "false"):
            v = v == "true"
        else:
            v = int(v.replace("(- ", "-").rstrip(")"))
        vals[m.group(1)] = v
    return status, vals


def z3_version():
    return subprocess.run(["z3", "--version"], capture_output=True, text=True, check=False).stdout.strip()  # noqa: S603,S607


# ------------------------------------------------------------------ A: PAT restriction

SENTINEL = "__corrupted__"
PERM_CHARS = '(re.* (re.union (re.range "a" "z") (re.range "0" "9") (str.to_re ".") (str.to_re "_") (str.to_re "*")))'


def smt_entry(e, perm):
    """A3/A4: entry e (literal or term) matches perm. Q2 shapes are excluded by callers."""
    x1 = "(str.substr %s 0 (- (str.len %s) 1))" % (e, e)
    x0 = "(str.substr %s 0 (- (str.len %s) 2))" % (e, e)
    wildcard = ('(and (str.suffixof ".*" {e}) (> (str.len {e}) 2) (not (str.contains {x0} "*")) '
                '(str.prefixof {x1} {p}) (> (str.len {p}) (str.len {x1})))').format(e=e, x0=x0, x1=x1, p=perm)
    return '(or (= %s "*") (= %s %s) %s)' % (e, e, perm, wildcard)


def smt_pat_allows(r, perm, p, e):
    """A1, A2, A5, A6, A7, D4. r: {"permissions": [..], "project": term, "environment": term,
    "corrupted": bool} with literal or term fields; None = no restriction."""
    if r is None:
        return "true"
    if r.get("corrupted"):
        return "false"  # D4
    parts = ["(or (= {r} 0) (= {r} {x}))".format(r=r["project"], x=p),        # A5
             "(or (= {r} 0) (= {r} {x}))".format(r=r["environment"], x=e)]    # A6
    perms = r["permissions"]
    if perms:
        on = r.get("filter_on", "true")
        parts.append("(=> %s (or %s))" % (on, " ".join(smt_entry(x, perm) for x in perms)))  # A2
    return "(and %s)" % " ".join(parts)


def lit_restriction(r):
    if r is None:
        return None
    if r.get("corrupted"):
        return {"corrupted": True}
    return {"permissions": [smt_str(x) for x in r["permissions"]],
            "project": str(r["project"]), "environment": str(r["environment"])}


def entry_kind(e):
    if e == "*":
        return "all"
    if e.endswith(".*") and len(e) > 2 and "*" not in e[:-2]:
        return "prefix"
    return "Q2" if "*" in e else "exact"


def pat_question(r, perm):
    if r is None:
        return None
    if r.get("corrupted"):
        return "Q3" if perm == SENTINEL else None
    for x in r["permissions"]:
        if entry_kind(x) == "Q2":
            return "Q2"
        if entry_kind(x) == "prefix" and perm in (x[:-2], x[:-1]):
            return "Q1"
    return None


PAT_TEMPLATES = [
    {"permissions": [], "project": 3, "environment": 0},
    {"permissions": [], "project": 0, "environment": 2},
    {"permissions": [], "project": 3, "environment": 2},
    {"permissions": ["secrets.read"], "project": 0, "environment": 0},
    {"permissions": ["secrets.*"], "project": 0, "environment": 0},
    {"permissions": ["*"], "project": 3, "environment": 0},
    {"permissions": ["secrets.read", "audit.*", "secrets.read"], "project": 1, "environment": 1},
    {"permissions": ["s.*", "secrets.write"], "project": 0, "environment": 0},
    {"corrupted": True, "column": " "},
    {"permissions": ["secrets*", "*.read"], "project": 0, "environment": 0},
]


def pat_shapes(r):
    """(rule, constraint) pairs: each decision boundary of SPEC A for template r."""
    out = []
    if r.get("corrupted"):
        return [("D4", "true"), ("D4", "(= perm %s)" % smt_str(SENTINEL)), ("D4", "(= perm \"*\")")]
    for dim, var in (("project", "p"), ("environment", "e")):
        v = r[dim]
        rule = "A5" if dim == "project" else "A6"
        if v:
            out += [(rule, "(= %s %d)" % (var, v)), (rule, "(= %s %d)" % (var, v + 1)),
                    (rule, "(= %s %d)" % (var, v - 1)), (rule, "(= %s 0)" % var)]
        else:
            out += [(rule, "(= %s 0)" % var), (rule, "(> %s 3)" % var)]
    for x in r["permissions"]:
        k, sx = entry_kind(x), smt_str(x)
        if k == "all":
            out += [("A3", '(= perm "")'), ("A3", "(> (str.len perm) 12)")]
        elif k == "exact":
            out += [("A3", "(= perm %s)" % sx),
                    ("A2", "(and (str.prefixof %s perm) (= (str.len perm) %d))" % (sx, len(x) + 1)),
                    ("A2", "(= perm %s)" % smt_str(x[:-1])),
                    ("A2", "(and (str.prefixof %s perm) (= (str.len perm) %d) (not (= perm %s)))"
                     % (smt_str(x[:-1]), len(x), sx))]
        elif k == "prefix":
            stem = x[:-1]
            out += [("A4", "(and (str.prefixof %s perm) (= (str.len perm) %d))" % (smt_str(stem), len(stem) + 1)),
                    ("A4", "(and (str.prefixof %s perm) (= (str.len perm) %d))" % (smt_str(stem), len(stem) + 4)),
                    ("A4", "(= perm %s)" % smt_str(stem)), ("A4", "(= perm %s)" % smt_str(stem[:-1])),
                    ("A4", "(and (str.prefixof %s perm) (= (str.len perm) %d) (not (str.prefixof %s perm)))"
                     % (smt_str(stem[:-1]), len(stem), smt_str(stem))),
                    ("A4", "(= perm %s)" % smt_str(x))]
        else:
            out += [("A2", "(= perm %s)" % sx), ("A2", "(= perm %s)" % smt_str(x.replace("*", "x")))]
    if not r["permissions"]:
        out.append(("A1", "(> (str.len perm) 0)"))
    return out


def pat_witnesses():
    out = []
    for r in PAT_TEMPLATES:
        lr = lit_restriction(r)
        allow = smt_pat_allows(lr, "perm", "p", "e")
        for rule, shape in pat_shapes(r):
            # A permission that repeats a wildcard entry verbatim matches it as an exact entry and
            # never reaches the wildcard path: "*" only where the shape names it.
            star = "true" if "*" in shape else '(not (str.contains perm "*"))'
            for verdict in (True, False):
                st, v = run(["(declare-const perm String)", "(declare-const p Int)", "(declare-const e Int)",
                             "(assert (str.in_re perm %s))" % PERM_CHARS, "(assert %s)" % star,
                             "(assert (and (>= p 0) (<= p 9) (>= e 0) (<= e 9) (<= (str.len perm) 24)))",
                             "(assert %s)" % shape, "(assert (= %s %s))" % (allow, "true" if verdict else "false")],
                            ["perm", "p", "e"])
                if st != "sat":
                    continue
                q = pat_question(r, v["perm"])
                w = {"rule": rule, "restriction": r, "permission": v["perm"], "project": v["p"],
                     "environment": v["e"], "expect": None if q else verdict}
                if q:
                    w["question"] = q
                out.append(w)
    return out


# ------------------------------------------------------------------ D: scopes column (no solver)

DECODE_CASES = [("D1", "", "unrestricted"), ("D2", " ", "corrupted"), ("D2", "\t\n", "corrupted"),
                ("D2", "null", "corrupted"), ("D2", "[]", "corrupted"), ("D2", '[""]', "corrupted"),
                ("D2", '["secrets.read",""]', "corrupted"), ("D2", "{}", "corrupted"),
                ("D2", "[1]", "corrupted"), ("D2", "not json", "corrupted"),
                ("D2", '["secrets.read"] x', "corrupted"), ("D3", '["secrets.read"]', ["secrets.read"]),
                ("D3", ' \n["secrets.read","audit.*"]\t', ["secrets.read", "audit.*"]),
                ("D3", '["a.b","a.b"]', ["a.b", "a.b"]), ("D2", '[" "]', "corrupted"),
                ("Q5", '[" secrets.read"]', None)]


def decode_witnesses():
    return [dict({"rule": r, "column": c, "expect": x}, **({"question": r} if r.startswith("Q") else {}))
            for r, c, x in DECODE_CASES]


# ------------------------------------------------------------------ B: network allow-list

ONES = (1 << 128) - 1
MAPPED = 0xFFFF << 32


def hexlit(n):
    return "#x%032x" % n


def smt_mask(kterm):
    """Prefix mask with the top k bits set; kterm is a 128-bit term."""
    return "(bvnot (bvlshr %s %s))" % (hexlit(ONES), kterm)


def smt_is_v4(a):
    return "(= (bvand %s %s) %s)" % (a, hexlit(ONES ^ 0xFFFFFFFF), hexlit(MAPPED))


def spec_entry(text):
    """B3-B8, Q4, Q5: ("v4"|"v6", net, k) on 128 bits, ("refused", rule) or ("question", qid)."""
    if text != text.strip():
        return ("question", "Q5")
    addr, slash, plen = text.partition("/")
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", addr) and re.search(r"(^|\.)0\d", addr):
            return ("question", "Q5")
        return ("refused", "B8")
    if not slash:
        return ("question", "Q4")
    if not re.fullmatch(r"[0-9]+", plen):
        return ("refused", "B8")
    if len(plen) > 1 and plen[0] == "0":
        return ("question", "Q5")
    k = int(plen)
    if ip.version == 4:
        if k > 32:
            return ("refused", "B8")
        return ("v4", (MAPPED | int(ip)) & (ONES ^ (ONES >> (96 + k))), 96 + k)              # B3
    if k > 128:
        return ("refused", "B8")
    if ip.ipv4_mapped is not None:
        if k == 32:
            return ("v4", MAPPED | int(ip.ipv4_mapped), 128)                                   # B5
        if k < 96:
            return ("refused", "B6")
        return ("v4", int(ip) & (ONES ^ (ONES >> k)), k)                                       # B7
    return ("v6", int(ip) & (ONES ^ (ONES >> k)), k)                                           # B4


def smt_entry_admits(fam, net, kterm, a):
    m = "(= (bvand %s %s) %s)" % (a, smt_mask(kterm), net)
    return m if fam == "v4" else "(and %s (not %s))" % (m, smt_is_v4(a))


def smt_list_admits(entries, a):
    parts = []
    for t in entries:
        ent = spec_entry(t)
        if ent[0] in ("v4", "v6"):
            parts.append(smt_entry_admits(ent[0], hexlit(ent[1]), hexlit(ent[2]), a))
    return "(or false %s)" % " ".join(parts)


def render(a, mapped_text=False):
    if (a >> 32) == 0xFFFF:
        v4 = ipaddress.IPv4Address(a & 0xFFFFFFFF)
        return "::ffff:%s" % v4 if mapped_text else str(v4)
    return str(ipaddress.IPv6Address(a))


CIDR_TEMPLATES = [
    ["10.0.0.0/8"], ["192.168.1.7/32"], ["0.0.0.0/0"], ["10.1.2.3/31"], ["128.0.0.0/1"],
    ["2001:db8::/32"], ["::/0"], ["::1/128"], ["2001:db8::/127"], ["::/80"], ["::/96"],
    ["::ffff:1.2.3.4/32"], ["::ffff:10.0.0.0/8"], ["::ffff:10.0.0.0/104"], ["::ffff:0:0/96"],
    ["::ffff:1.2.3.4/128"], ["::ffff:1.2.3.0/33"], ["::ffff:1.2.3.4/95"], ["::ffff:1.2.3.4/0"],
    ["10.0.0.0/33"], ["10.0.0.0/"], ["10.0.0.0/-1"], ["2001:db8::/129"], ["garbage"], [""],
    ["bad/99", "10.0.0.0/8"], ["::ffff:10.0.0.0/8", "10.0.0.0/8"], [],
    ["10.0.0.0/9", "10.128.0.0/9"], ["10.0.0.0/8", "2001:db8::/32"], ["10.0.0.1"], [" 10.0.0.0/8"],
    ["010.0.0.0/8"], ["10.0.0.0/08"],
]
BAD_SOURCES = ["", "1.2.3", "1.2.3.4.5", "::g", "1.2.3.4/32", "256.1.1.1"]


def cidr_question(entries):
    for t in entries:
        ent = spec_entry(t)
        if ent[0] == "question":
            return ent[1]
    return None


def naive_net(t):
    """The network a plain CIDR parser reads (no mapped rule): candidate addresses to test."""
    try:
        n = ipaddress.ip_network(t.strip(), strict=False)
    except ValueError:
        return None
    if n.version == 4:
        return (MAPPED | int(n.network_address), MAPPED | int(n.broadcast_address))
    return (int(n.network_address), int(n.broadcast_address))


def cidr_witnesses():
    out = []
    for entries in CIDR_TEMPLATES:
        q = cidr_question(entries)
        adm = smt_list_admits(entries, "a")
        adm_lo = smt_list_admits(entries, "(bvsub a #x%032x)" % 1)
        adm_hi = smt_list_admits(entries, "(bvadd a #x%032x)" % 1)
        shapes = [("first-in", "(and %s (not (= a #x%032x)) (not %s))" % (adm, 0, adm_lo)),
                  ("last-in", "(and %s (not (= a %s)) (not %s))" % (adm, hexlit(ONES), adm_hi)),
                  ("first-out", "(and (not %s) (not (= a #x%032x)) %s)" % (adm, 0, adm_lo)),
                  ("last-out", "(and (not %s) (not (= a %s)) %s)" % (adm, hexlit(ONES), adm_hi))]
        found = set()
        for name, shape in shapes:
            block = []
            for _ in range(2):  # up to two boundaries of each kind (a union has several)
                st, v = run(["(declare-const a (_ BitVec 128))", "(assert %s)" % shape] + block, ["a"])
                if st != "sat":
                    break
                found.add(v["a"])
                block.append("(assert (not (= a %s)))" % hexlit(v["a"]))
        for t in entries:  # what a naive parser would admit, and the IPv4 net a mapped text names
            nn = naive_net(t)
            if nn:
                found.update(nn)
        found.update([1, MAPPED | 0x0A000001, MAPPED | 0x01020304])
        for a in sorted(found):
            st, _ = run(["(declare-const a (_ BitVec 128))", "(assert (= a %s))" % hexlit(a), "(assert %s)" % adm])
            verdict = st == "sat"
            rule = rule_for_list(entries)
            texts = [render(a)] + ([render(a, True)] if (a >> 32) == 0xFFFF else [])
            for i, src in enumerate(texts):
                w = {"rule": rule if i == 0 else "B9", "entries": entries, "ip": src,
                     "expect": None if q else verdict}
                if q:
                    w["question"] = q
                out.append(w)
    for src in BAD_SOURCES:
        out.append({"rule": "B1", "entries": ["0.0.0.0/0", "::/0"], "ip": src, "expect": False})
    out.append({"rule": "B1", "entries": ["0.0.0.0/0"], "ip": " 1.2.3.4", "expect": None, "question": "Q5"})
    return out


def rule_for_list(entries):
    if not entries:
        return "B1"
    rules = []
    for t in entries:
        ent = spec_entry(t)
        if ent[0] in ("refused", "question"):
            rules.append(ent[1])
        elif ent[0] == "v6":
            rules.append("B4")
        elif ":" in t:
            rules.append("B5" if t.endswith("/32") else "B7")
        else:
            rules.append("B3")
    return "+".join(sorted(set(rules)))


def spec_normalize(t):
    """N1-N3 on a new entry: (expected text | None for refused, rule)."""
    ent = spec_entry(t)
    if ent[0] == "refused" and ent[1] == "B8":
        return None, "B8"
    addr, _, plen = t.partition("/")
    ip = ipaddress.ip_address(addr)
    if ip.version == 6 and ip.ipv4_mapped is not None and int(plen) < 96:
        k = int(plen)
        if k <= 32:
            return str(ipaddress.ip_network("%s/%d" % (ip.ipv4_mapped, k), strict=False)), "N1"
        return None, "N2"
    return t, "N3"


NORMALIZE_CASES = ["::ffff:1.2.3.4/32", "::ffff:1.2.3.4/24", "::ffff:1.2.3.4/0", "::ffff:1.2.3.4/33",
                   "::ffff:1.2.3.4/95", "::ffff:1.2.3.4/96", "::ffff:1.2.3.4/128", "10.0.0.0/8",
                   "2001:db8::/32", "64:ff9b::1.2.3.4/96", "::1.2.3.4/32", "10.0.0.0/33"]


def normalize_witnesses():
    out = []
    for t in NORMALIZE_CASES:
        exp, rule = spec_normalize(t)
        out.append({"rule": rule, "entry": t, "expect": exp})
    return out


# ------------------------------------------------------------------ C: RBAC decision

ROLES = [("read", False, ["secrets.read"]), ("rw", False, ["secrets.read", "secrets.write"]),
         ("audit", False, ["audit.read"]),
         ("admin", True, ["secrets.read", "secrets.write", "secrets.delete", "users.read", "roles.read",
                          "roles.assign", "audit.read"])]
C_PERMS = ["secrets.read", "secrets.write", "secrets.delete", "audit.read", "users.write"]


def smt_covers(gp, ge, p, e):
    """C1."""
    return "(and (or (= {gp} 0) (= {gp} {p})) (or (= {ge} 0) (= {ge} {e})))".format(gp=gp, ge=ge, p=p, e=e)


def smt_member(mp, p):
    """C2: a membership at project mp counts at target project p."""
    return "(or (= %s 0) (= %s %s))" % (mp, mp, p)


def smt_role_attr(roles, rterm, perm):
    """(override, has-permission) of the role whose index is rterm."""
    byp, has = "false", "false"
    for i, (_, b, perms) in reversed(list(enumerate(roles))):
        byp = "(ite (= %s %d) %s %s)" % (rterm, i, "true" if b in (True, "true") else ("false" if b in (False, "false") else b), byp)
        hp = "(or false %s)" % " ".join("(= %s %s)" % (perm, x) for x in perms)
        has = "(ite (= %s %d) %s %s)" % (rterm, i, hp, has)
    return byp, has


def smt_covering(world, p, e):
    """C1-C3: list of (condition, role term) for every grant that counts at {p, e}."""
    cov = []
    for g in world["user_grants"]:
        cov.append(("(and (not %s) %s)" % (g["expired"], smt_covers(g["project"], g["environment"], p, e)), g["role"]))
    for g in world["group_grants"]:
        mem = "(or false %s)" % " ".join("(and (= %s %s) %s)" % (m["group"], g["group"], smt_member(m["project"], p))
                                         for m in world["memberships"])
        cov.append(("(and (not %s) %s %s)" % (g["expired"], smt_covers(g["project"], g["environment"], p, e), mem), g["role"]))
    return cov


def smt_decision(world, actor, perm, p, e, restriction):
    """C4-C7 for one principal whose grants and memberships are world's."""
    roles = world["roles"]
    cov = smt_covering(world, p, e)
    any_role = "(or false %s)" % " ".join(c for c, _ in cov)
    byp = "(or false %s)" % " ".join("(and %s %s)" % (c, smt_role_attr(roles, r, perm)[0]) for c, r in cov)
    has = "(or false %s)" % " ".join("(and %s %s)" % (c, smt_role_attr(roles, r, perm)[1]) for c, r in cov)
    if actor == "machine":
        byp = "false"  # C5
    return "(and %s %s (or %s %s))" % (smt_pat_allows(restriction, perm, p, e), any_role, byp, has)


WORLD = {  # one world; ids are what the Go replay creates
    "user_grants": [
        {"user": 101, "role": "rw", "project": 1, "environment": 0, "expired": False},
        {"user": 102, "role": "rw", "project": 1, "environment": 2, "expired": False},
        {"user": 103, "role": "read", "project": 0, "environment": 0, "expired": False},
        {"user": 104, "role": "admin", "project": 2, "environment": 0, "expired": False},
        {"user": 105, "role": "rw", "project": 0, "environment": 0, "expired": True},
        {"user": 105, "role": "read", "project": 3, "environment": 0, "expired": False},
        {"user": 109, "role": "admin", "project": 0, "environment": 0, "expired": False},
        {"user": 110, "role": "audit", "project": 0, "environment": 3, "expired": False},
    ],
    "group_grants": [
        {"group": 1, "role": "rw", "project": 1, "environment": 0, "expired": False},
        {"group": 2, "role": "read", "project": 0, "environment": 2, "expired": False},
        {"group": 3, "role": "admin", "project": 3, "environment": 1, "expired": True},
    ],
    "memberships": [
        {"user": 106, "group": 1, "project": 0}, {"user": 107, "group": 1, "project": 1},
        {"user": 108, "group": 1, "project": 2}, {"user": 108, "group": 2, "project": 0},
        {"user": 103, "group": 3, "project": 0},
    ],
    "machine_grants": [{"machine": 501, "role": "admin", "project": 0, "environment": 0},
                       {"machine": 502, "role": "read", "project": 2, "environment": 1}],
}
C_RESTRICTIONS = [None, {"permissions": [], "project": 1, "environment": 0},
                  {"permissions": [], "project": 0, "environment": 2},
                  {"permissions": ["secrets.read"], "project": 0, "environment": 0}]


def principal_world(actor, pid):
    """The world restricted to one principal, in encoding form (literal terms)."""
    ridx = {n: str(i) for i, (n, _, _) in enumerate(ROLES)}
    roles = [(n, b, [smt_str(x) for x in ps]) for n, b, ps in ROLES]
    b = lambda x: "true" if x else "false"  # noqa: E731
    if actor == "machine":
        ug = [{"role": ridx[g["role"]], "project": str(g["project"]), "environment": str(g["environment"]),
               "expired": "false"} for g in WORLD["machine_grants"] if g["machine"] == pid]
        return {"roles": roles, "user_grants": ug, "group_grants": [], "memberships": []}
    ug = [{"role": ridx[g["role"]], "project": str(g["project"]), "environment": str(g["environment"]),
           "expired": b(g["expired"])} for g in WORLD["user_grants"] if g["user"] == pid]
    ms = [{"group": str(m["group"]), "project": str(m["project"])} for m in WORLD["memberships"] if m["user"] == pid]
    gg = [{"group": str(g["group"]), "role": ridx[g["role"]], "project": str(g["project"]),
           "environment": str(g["environment"]), "expired": b(g["expired"])} for g in WORLD["group_grants"]]
    return {"roles": roles, "user_grants": ug, "group_grants": gg, "memberships": ms}


def rbac_witnesses():
    out = []
    principals = sorted({("user", g["user"]) for g in WORLD["user_grants"]} | {("user", m["user"]) for m in WORLD["memberships"]}
                        | {("machine", g["machine"]) for g in WORLD["machine_grants"]} | {("user", 199)})
    perm_dom = "(or %s)" % " ".join("(= perm %s)" % smt_str(x) for x in C_PERMS)
    for actor, pid in principals:
        w = principal_world(actor, pid)
        scopes = {(int(g["project"]), int(g["environment"])) for g in w["user_grants"] + w["group_grants"]} | {(0, 0)}
        shapes = []
        for gp, ge in sorted(scopes):
            shapes += [("C1", gp, ge), ("C1", gp + 1, ge), ("C1", gp, ge + 1), ("C1", gp, 0), ("C1", 0, ge)]
            if gp:
                shapes.append(("C1", gp - 1, ge))
        for r in C_RESTRICTIONS if actor == "user" else [None]:
            dec = smt_decision(w, actor, "perm", "p", "e", lit_restriction(r))
            for rule, sp, se in sorted(set(shapes)):
                for verdict in (True, False):
                    st, v = run(["(declare-const perm String)", "(declare-const p Int)", "(declare-const e Int)",
                                 "(assert %s)" % perm_dom, "(assert (and (= p %d) (= e %d)))" % (sp, se),
                                 "(assert (= %s %s))" % (dec, "true" if verdict else "false")], ["perm"])
                    if st == "sat":
                        out.append({"rule": rule if r is None else "C7", "actor": actor, "principal": pid,
                                    "restriction": r, "permission": v["perm"], "project": sp,
                                    "environment": se, "expect": verdict})
    return out


# ------------------------------------------------------------------ properties P-a..P-d

def sym_world(ng=2, ngg=2, nm=2, nroles=3):
    d, w = [], {"roles": [], "user_grants": [], "group_grants": [], "memberships": []}
    for i in range(nroles):
        d += ["(declare-const rb%d Bool)" % i, "(declare-const rp%d_0 String)" % i, "(declare-const rp%d_1 String)" % i]
        w["roles"].append(("r%d" % i, "rb%d" % i, ["rp%d_0" % i, "rp%d_1" % i]))
    for kind, n in (("ug", ng), ("gg", ngg)):
        for i in range(n):
            g = {f: "%s%d_%s" % (kind, i, f) for f in ("role", "project", "environment", "expired", "group")}
            d += ["(declare-const %s Int)" % g[f] for f in ("role", "project", "environment", "group")]
            d += ["(declare-const %s Bool)" % g["expired"],
                  "(assert (and (>= {r} 0) (< {r} {n}) (>= {p} 0) (>= {e} 0)))".format(
                      r=g["role"], n=nroles, p=g["project"], e=g["environment"])]
            w["user_grants" if kind == "ug" else "group_grants"].append(g)
    for i in range(nm):
        m = {"group": "m%d_group" % i, "project": "m%d_project" % i}
        d += ["(declare-const %s Int)" % m["group"], "(declare-const %s Int)" % m["project"],
              "(assert (>= %s 0))" % m["project"]]
        w["memberships"].append(m)
    return d, w


def sym_restriction():
    d = ["(declare-const rx_p Int)", "(declare-const rx_e Int)", "(declare-const rx_on Bool)",
         "(declare-const rx0 String)", "(declare-const rx1 String)",
         "(assert (and (>= rx_p 0) (>= rx_e 0)))"]
    for x in ("rx0", "rx1"):  # Q2 shapes are not encoded
        d.append('(assert (or (= {x} "*") (not (str.contains {x} "*")) (and (str.suffixof ".*" {x}) '
                 '(not (str.contains (str.substr {x} 0 (- (str.len {x}) 2)) "*")))))'.format(x=x))
    return d, {"permissions": ["rx0", "rx1"], "filter_on": "rx_on", "project": "rx_p", "environment": "rx_e"}


REQ = ["(declare-const perm String)", "(declare-const p Int)", "(declare-const e Int)", "(assert (and (>= p 0) (>= e 0)))"]


def prop_a():
    d, w = sym_world()
    dr, r = sym_restriction()
    return d + dr + REQ + ["(assert (and %s (not %s)))" % (smt_decision(w, "user", "perm", "p", "e", r),
                                                           smt_decision(w, "user", "perm", "p", "e", None))]


def prop_b():
    """Without a restriction; with one it follows from P-a (a restriction only narrows)."""
    d, w = sym_world()
    # independent statement of "some grant counts": implication form, not smt_covers/smt_member
    def cov(g, p, e):
        return "(and (not {x}) (=> (distinct {gp} 0) (= {gp} {p})) (=> (distinct {ge} 0) (= {ge} {e})))".format(
            x=g["expired"], gp=g["project"], ge=g["environment"], p=p, e=e)
    some = [cov(g, "p", "e") for g in w["user_grants"]]
    some += ["(and %s (or false %s))" % (cov(g, "p", "e"), " ".join(
        "(and (= {mg} {gg}) (=> (distinct {mp} 0) (= {mp} p)))".format(mg=m["group"], gg=g["group"], mp=m["project"])
        for m in w["memberships"])) for g in w["group_grants"]]
    return d + REQ + ["(assert (not (or %s)))" % " ".join(some),
                      "(assert %s)" % smt_decision(w, "user", "perm", "p", "e", None)]


def prop_c():
    d, w = sym_world()
    wide = {"roles": w["roles"], "user_grants": [], "group_grants": [], "memberships": []}
    for kind in ("user_grants", "group_grants", "memberships"):
        for i, g in enumerate(w[kind]):
            g2 = dict(g)
            for f in ("project", "environment") if kind != "memberships" else ("project",):
                flag = "wd_%s_%d_%s" % (kind, i, f)
                d.append("(declare-const %s Bool)" % flag)
                g2[f] = "(ite %s 0 %s)" % (flag, g[f])
            wide[kind].append(g2)
    return d + REQ + ["(assert (and %s (not %s)))" % (smt_decision(w, "user", "perm", "p", "e", None),
                                                       smt_decision(wide, "user", "perm", "p", "e", None))]


def smt_in_prefix(fam, net, k, a):
    """Independent statement of 'a lies in the prefix': bit by bit, plus the family (B3/B4)."""
    bits = " ".join("(=> (bvugt {k} #x{i:032x}) (= ((_ extract {b} {b}) {a}) ((_ extract {b} {b}) {n})))".format(
        k=k, i=i, b=127 - i, a=a, n=net) for i in range(128))
    famc = smt_is_v4(a) if fam == "v4" else "(not %s)" % smt_is_v4(a)
    return "(and %s %s)" % (famc, bits)


def prop_d(fam):
    pre = ["(declare-const a (_ BitVec 128))", "(declare-const net (_ BitVec 128))", "(declare-const k (_ BitVec 128))",
           "(assert (bvule k #x%032x))" % 128]
    if fam == "v4":
        pre += ["(assert (bvuge k #x%032x))" % 96, "(assert %s)" % smt_is_v4("net")]
    else:
        pre.append("(assert (not %s))" % smt_is_v4("net"))
    return pre + ["(assert (and %s (not %s)))" % (smt_entry_admits(fam, "net", "k", "a"), smt_in_prefix(fam, "net", "k", "a"))]


PROPERTIES = [("P-a restriction only narrows", prop_a), ("P-b deny by default", prop_b),
              ("P-c wider grant never loses access", prop_c),
              ("P-d IPv4 entry admits only its prefix", lambda: prop_d("v4")),
              ("P-d IPv6 entry admits only its prefix", lambda: prop_d("v6"))]


def check_properties(verbose=True):
    bad = 0
    for name, build in PROPERTIES:
        st, _ = run(build())
        bad += st != "unsat"
        if verbose:
            print("%-42s %s" % (name, "holds (negation UNSAT)" if st == "unsat" else "VIOLATED (negation SAT)"))
    return bad


# ------------------------------------------------------------------ examples stated by the sources

def holds(formula, decls=()):
    return run(list(decls) + ["(assert %s)" % formula])[0] == "sat"


def _admin_world():
    roles = [(n, b, [smt_str(x) for x in ps]) for n, b, ps in ROLES]
    return {"roles": roles, "user_grants": [{"role": "3", "project": "0", "environment": "0", "expired": "false"}],
            "group_grants": [], "memberships": []}


def _dec(w, perm, p, e, r, actor="user"):
    return holds(smt_decision(w, actor, smt_str(perm), str(p), str(e), lit_restriction(r)))


EXAMPLES = [
    ("ADR-042: secrets.read token of a global admin is denied secrets.write",
     lambda: not _dec(_admin_world(), "secrets.write", 1, 0, {"permissions": ["secrets.read"], "project": 0, "environment": 0})),
    ("ADR-042: project-3 token of a global admin acts in project 3",
     lambda: _dec(_admin_world(), "secrets.read", 3, 0, {"permissions": [], "project": 3, "environment": 0})),
    ("ADR-042: project-3 token is denied in project 4 and at global scope",
     lambda: not _dec(_admin_world(), "secrets.read", 4, 0, {"permissions": [], "project": 3, "environment": 0})
     and not _dec(_admin_world(), "secrets.read", 0, 0, {"permissions": [], "project": 3, "environment": 0})),
    ("ADR-042 addendum: environment token is denied at environment 0",
     lambda: not _dec(_admin_world(), "secrets.read", 1, 0, {"permissions": [], "project": 0, "environment": 2})),
    ("ADR-084: a machine never gets the override",
     lambda: not _dec(_admin_world(), "users.write", 1, 0, None, actor="machine")),
    ("UserGroup doc: a project-1 membership confers nothing in project 2",
     lambda: not _dec(principal_world("user", 107), "secrets.read", 2, 0, None)),
    ("ee070d561: ::ffff:1.2.3.4/32 admits 1.2.3.4 and not ::1",
     lambda: holds(smt_list_admits(["::ffff:1.2.3.4/32"], hexlit(MAPPED | 0x01020304)))
     and not holds(smt_list_admits(["::ffff:1.2.3.4/32"], hexlit(1)))),
    ("32c81d92b: ::ffff:10.0.0.0/8 admits no 10.0.0.1",
     lambda: not holds(smt_list_admits(["::ffff:10.0.0.0/8"], hexlit(MAPPED | 0x0A000001)))),
    ("ParseAllowlistCIDR doc: ::/8 admits no IPv4 client",
     lambda: not holds(smt_list_admits(["::/8"], hexlit(MAPPED | 0x0A000001)))),
]


def check_examples(verbose=True):
    bad = 0
    for name, f in EXAMPLES:
        ok = f()
        bad += not ok
        if verbose:
            print("%-72s %s" % (name, "ok" if ok else "FAILS"))
    return bad


# ------------------------------------------------------------------ main

def witness_doc():
    ws = {"pat": pat_witnesses(), "decode": decode_witnesses(), "cidr": cidr_witnesses(),
          "normalize": normalize_witnesses(), "rbac": rbac_witnesses()}
    for kind, items in ws.items():
        seen, uniq = set(), []
        for w in items:
            key = json.dumps(w, sort_keys=True)
            if key not in seen:
                seen.add(key)
                w["id"] = "%s-%s" % (kind, hashlib.sha256(key.encode()).hexdigest()[:10])
                uniq.append(w)
        ws[kind] = uniq
    return {"generator": "docs/formal/smt-decisions/smtdec.py witnesses", "solver": z3_version(),
            "spec": "docs/formal/smt-decisions/SPEC.md", "sentinel": SENTINEL,
            "roles": [{"name": n, "override": b, "permissions": ps} for n, b, ps in ROLES],
            "world": WORLD, **ws}


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "all"
    if cmd == "witnesses":
        out = argv[2] if len(argv) > 2 else "-"
        doc = json.dumps(witness_doc(), indent=1, sort_keys=True) + "\n"
        if out == "-":
            sys.stdout.write(doc)
        else:
            with open(out, "w") as f:
                f.write(doc)
            print("wrote %s (%d bytes)" % (out, len(doc)), file=sys.stderr)
        return 0
    bad = 0
    if cmd in ("properties", "all"):
        bad += check_properties()
    if cmd in ("examples", "all"):
        bad += check_examples()
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
