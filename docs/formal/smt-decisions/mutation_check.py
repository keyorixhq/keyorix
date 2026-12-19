#!/usr/bin/env python3
"""Shows each property and source example of smtdec.py is load-bearing (SMT-DECISION-1).

Each mutant plants one bug in the ENCODING (in memory, by replacing a function of
smtdec) and the checks must then fail. A mutant that survives means the properties and
examples do not constrain that part of the encoding. Exit 0 = baseline clean and every
mutant killed.
"""

import sys

import smtdec as S

_orig = {name: getattr(S, name) for name in (
    "smt_decision", "smt_covers", "smt_mask", "smt_entry_admits", "spec_entry", "smt_pat_allows", "smt_member")}


def restriction_grants(world, actor, perm, p, e, restriction):
    """A restriction that lists the permission grants it without any role (C7 broken)."""
    base = _orig["smt_decision"](world, actor, perm, p, e, restriction)
    if restriction is None or not restriction.get("permissions"):
        return base
    return "(or %s %s)" % (base, _orig["smt_pat_allows"](restriction, perm, p, e))


def no_roles_allow(world, actor, perm, p, e, restriction):
    """No covering role: allow (C4 broken)."""
    cov = S.smt_covering(world, p, e)
    return "(or %s (not (or false %s)))" % (_orig["smt_decision"](world, actor, perm, p, e, restriction),
                                             " ".join(c for c, _ in cov))


def env_exact(gp, ge, p, e):
    """Environment 0 on a grant read as an exact environment (C1 broken)."""
    return "(and (or (= {gp} 0) (= {gp} {p})) (= {ge} {e}))".format(gp=gp, ge=ge, p=p, e=e)


def mask_short(kterm):
    """Prefix mask one bit short (B3/B4 off by one)."""
    return _orig["smt_mask"]("(bvsub %s #x%032x)" % (kterm, 1))


def v6_admits_v4(fam, net, kterm, a):
    """An IPv6 entry also admits the IPv4 family (B4 broken)."""
    return "(= (bvand %s %s) %s)" % (a, S.smt_mask(kterm), net)


def legacy_as_v6(text):
    """The stored ::ffff:a.b.c.d/32 read as the IPv6 network ::/32 (B5 broken)."""
    ent = _orig["spec_entry"](text)
    if ent[0] == "v4" and ":" in text and text.endswith("/32"):
        return ("v6", 0, 32)
    return ent


def env_zero_passes(r, perm, p, e):
    """An environment token passes at environment 0 (A6 broken)."""
    if r is None or r.get("corrupted"):
        return _orig["smt_pat_allows"](r, perm, p, e)
    r2 = dict(r, environment="(ite (= %s 0) 0 %s)" % (e, r["environment"]))
    return _orig["smt_pat_allows"](r2, perm, p, e)


def machine_overrides(world, actor, perm, p, e, restriction):
    """A machine gets the override (C5 broken)."""
    return _orig["smt_decision"](world, "user", perm, p, e, restriction)


def membership_global(mp, p):
    """A project membership counts in every project (C2 broken)."""
    return "true"


MUTANTS = [("restriction grants without a role", "smt_decision", restriction_grants),
           ("no roles allows", "smt_decision", no_roles_allow),
           ("grant environment 0 read as exact", "smt_covers", env_exact),
           ("CIDR mask one bit short", "smt_mask", mask_short),
           ("IPv6 entry admits IPv4 family", "smt_entry_admits", v6_admits_v4),
           ("legacy mapped /32 read as ::/32", "spec_entry", legacy_as_v6),
           ("environment token passes at env 0", "smt_pat_allows", env_zero_passes),
           ("machine gets the override", "smt_decision", machine_overrides),
           ("project membership counts everywhere", "smt_member", membership_global)]


def failures():
    return S.check_properties(verbose=False) + S.check_examples(verbose=False)


def main():
    base = failures()
    print("%-40s %s" % ("baseline", "clean" if base == 0 else "%d FAILURES" % base))
    survivors = 0
    for name, attr, fn in MUTANTS:
        setattr(S, attr, fn)
        try:
            n = failures()
        finally:
            setattr(S, attr, _orig[attr])
        survivors += n == 0
        print("%-40s %s" % (name, "killed (%d checks fail)" % n if n else "SURVIVED"))
    return 1 if base or survivors else 0


if __name__ == "__main__":
    sys.exit(main())
