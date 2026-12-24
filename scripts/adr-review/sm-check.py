#!/usr/bin/env python3
"""Structural checks over the lifecycle state machines in docs/adr-review/sm/.

Reads one TSV per lifecycle object and reports, per object:

  unreachable   states with no incoming transition, or not reachable from [*]
  dead ends     states with no transition to another state, not marked terminal
  traps         non-terminal states that can reach neither a terminal state
                nor an initial state (a target of a [*] transition)
  nondeterminism  same from+event, different targets, guards not provably disjoint
  empty cells   state x event pairs with no transition
  cross-object  rules from _cross.tsv: when the trigger fires, every live state
                of the target object needs a transition into the required states
  quotes        every row that cites an ADR must quote it verbatim (25 words or
                fewer) under the named heading; INFERRED rows need a reason

It does not decide whether a reported item is a defect: a transition table
written from ADR text is a hypothesis, and so is everything derived from it.
It reads files only; it never writes and never touches the network.

File format (tab separated, UTF-8):

  #object: <name>            optional, defaults to the file name
  #terminal: a, b            states that are allowed to have no way out
  #events-extra: x, y        events to add as columns of the state x event table
  from  event  guard  to  effects  source  quote     (header row, required)

  from/to   a state name; [*] is the pseudo state before creation
  guard     empty (always) or atoms joined by " & "; an atom is name, !name or
            key=value. Two guards are disjoint when one has name and the other
            !name, or both set the same key to different values.
  source    "ADR-nnn §Heading" (nested: "§Outer / Inner") or "INFERRED"
  quote     the verbatim ADR words, or for INFERRED the one-line reason

  _cross.tsv columns:
  trigger_object  trigger_event  target_object  target_event  required_to  source  quote

Usage:
  sm-check.py [--docs DIR] [--no-quotes] SM_DIR
  sm-check.py --mermaid SM_DIR                       (diagrams for the review doc)
  sm-check.py [--docs DIR] --findings FINDINGS.tsv   (quotes of a findings table)
  sm-check.py --self-test

Exit status: 0 report written, 1 self test failed, 2 malformed input or a quote
that does not check out. Structural findings do not change the exit status:
they are the output.
"""

import argparse
import glob
import os
import re
import sys

INITIAL = "[*]"
COLUMNS = ["from", "event", "guard", "to", "effects", "source", "quote"]
CROSS_COLUMNS = ["trigger_object", "trigger_event", "target_object",
                 "target_event", "required_to", "source", "quote"]
MAX_QUOTE_WORDS = 25


class Machine:
    def __init__(self, name, path):
        self.name = name
        self.path = path
        self.terminal = set()
        self.extra_events = []
        self.rows = []  # dicts with COLUMNS plus "line"

    def states(self):
        seen = []
        for r in self.rows:
            for s in (r["from"], r["to"]):
                if s != INITIAL and s not in seen:
                    seen.append(s)
        for s in sorted(self.terminal):
            if s not in seen:
                seen.append(s)
        return seen

    def initial_states(self):
        return {r["to"] for r in self.rows if r["from"] == INITIAL and r["to"] != INITIAL}

    def events(self):
        """Events that can happen to an existing object (not creation only)."""
        seen = []
        for r in self.rows:
            if r["from"] != INITIAL and r["event"] not in seen:
                seen.append(r["event"])
        for e in self.extra_events:
            if e not in seen:
                seen.append(e)
        return seen


def log(msg):
    print("sm-check: " + msg)


def split_list(text):
    return [p.strip() for p in text.split(",") if p.strip()]


def read_table(path, columns, errors):
    """Returns (directives, rows). A row is a dict with a "line" number."""
    directives, rows, header = {}, [], None
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            if line.startswith("#"):
                m = re.match(r"#([a-z-]+):\s*(.*)$", line)
                if m:
                    directives.setdefault(m.group(1), []).append(m.group(2).strip())
                continue
            cells = line.split("\t")
            if header is None:
                header = cells
                if header != columns:
                    errors.append("%s:%d: header is %r, want %r" % (path, n, header, columns))
                    return directives, []
                continue
            if len(cells) == len(columns) - 1:
                # an editor strips the tab before an empty last cell
                cells.append("")
            if len(cells) != len(columns):
                errors.append("%s:%d: %d cells, want %d" % (path, n, len(cells), len(columns)))
                continue
            row = {c: v.strip() for c, v in zip(columns, cells)}
            row["line"] = n
            rows.append(row)
    if header is None:
        errors.append("%s: no header row" % path)
    return directives, rows


def load_dir(sm_dir, errors):
    machines, cross = {}, []
    paths = sorted(glob.glob(os.path.join(sm_dir, "*.tsv")))
    if not paths:
        errors.append("%s: no .tsv files" % sm_dir)
    for path in paths:
        base = os.path.basename(path)
        if base == "_cross.tsv":
            _, cross = read_table(path, CROSS_COLUMNS, errors)
            log("read %s: %d cross-object rules" % (path, len(cross)))
            continue
        if base.startswith("_"):
            log("skip %s (name starts with _)" % path)
            continue
        directives, rows = read_table(path, COLUMNS, errors)
        name = (directives.get("object") or [base[:-4]])[0]
        m = Machine(name, path)
        for t in directives.get("terminal", []):
            m.terminal.update(split_list(t))
        for e in directives.get("events-extra", []):
            m.extra_events.extend(split_list(e))
        m.rows = rows
        for r in rows:
            if not r["from"] or not r["event"] or not r["to"]:
                errors.append("%s:%d: from, event and to are required" % (path, r["line"]))
        if name in machines:
            errors.append("%s: object %r already defined by %s" % (path, name, machines[name].path))
        machines[name] = m
        log("read %s: object %s, %d transitions" % (path, name, len(rows)))
    return machines, cross


# ---- structural checks ------------------------------------------------------

def edges(m):
    out = {}
    for r in m.rows:
        out.setdefault(r["from"], set()).add(r["to"])
    return out


def reach(start, out):
    seen, todo = set(), list(start)
    while todo:
        s = todo.pop()
        if s in seen:
            continue
        seen.add(s)
        todo.extend(out.get(s, ()))
    return seen


def check_unreachable(m):
    out = edges(m)
    incoming = {s: set() for s in m.states()}
    for r in m.rows:
        if r["to"] != r["from"] and r["to"] in incoming:
            incoming[r["to"]].add(r["from"])
    reachable = reach([INITIAL], out)
    res = []
    for s in m.states():
        if not incoming[s]:
            res.append((s, "no incoming transition"))
        elif s not in reachable:
            res.append((s, "not reachable from [*]"))
    return res


def check_dead_ends(m):
    out = edges(m)
    res = []
    for s in m.states():
        if s in m.terminal:
            continue
        if not (out.get(s, set()) - {s}):
            res.append((s, "only self loops" if s in out else "no outgoing transition"))
    return res


def check_traps(m):
    out = edges(m)
    goals = set(m.terminal) | m.initial_states() | {INITIAL}
    return [s for s in m.states()
            if s not in goals and not (reach([s], out) & goals)]


def parse_guard(g):
    atoms = {}
    for a in [p.strip() for p in g.split("&") if p.strip()]:
        if "=" in a:
            k, v = a.split("=", 1)
            atoms[k.strip()] = v.strip()
        elif a.startswith("!"):
            atoms[a[1:].strip()] = False
        else:
            atoms[a] = True
    return atoms


def guards_disjoint(g1, g2):
    a, b = parse_guard(g1), parse_guard(g2)
    return any(k in b and b[k] != v for k, v in a.items())


def check_nondeterminism(m):
    res = []
    by_key = {}
    for r in m.rows:
        by_key.setdefault((r["from"], r["event"]), []).append(r)
    for (frm, ev), rows in by_key.items():
        for i in range(len(rows)):
            for j in range(i + 1, len(rows)):
                a, b = rows[i], rows[j]
                if a["to"] != b["to"] and not guards_disjoint(a["guard"], b["guard"]):
                    res.append((frm, ev, a["guard"] or "(always)", a["to"],
                                b["guard"] or "(always)", b["to"], a["line"], b["line"]))
    return res


def check_empty_cells(m):
    handled = {(r["from"], r["event"]) for r in m.rows}
    live, term = [], []
    for s in m.states():
        for e in m.events():
            if (s, e) not in handled:
                (term if s in m.terminal else live).append((s, e))
    return live, term


def check_cross(machines, cross):
    res = []
    for c in cross:
        where = "_cross.tsv:%d" % c["line"]
        trig, tgt = machines.get(c["trigger_object"]), machines.get(c["target_object"])
        label = "%s.%s -> %s.%s" % (c["trigger_object"], c["trigger_event"],
                                    c["target_object"], c["target_event"])
        if trig is None or tgt is None:
            res.append((label, "object %s has no TSV" % (
                c["trigger_object"] if trig is None else c["target_object"]), where))
            continue
        if not any(r["event"] == c["trigger_event"] for r in trig.rows):
            res.append((label, "trigger event %s is not a transition of %s" % (
                c["trigger_event"], trig.name), where))
        required = set(split_list(c["required_to"]))
        missing = [s for s in required if s not in tgt.states()]
        if missing:
            res.append((label, "required state(s) %s not in %s" % (", ".join(missing), tgt.name), where))
        for s in tgt.states():
            if s in required or s in tgt.terminal:
                continue
            rows = [r for r in tgt.rows if r["from"] == s and r["event"] == c["target_event"]]
            if not rows:
                res.append((label, "%s state %s has no transition on %s" % (tgt.name, s, c["target_event"]), where))
            elif any(r["to"] not in required for r in rows):
                res.append((label, "%s state %s on %s can stay outside {%s}" % (
                    tgt.name, s, c["target_event"], ", ".join(sorted(required))), where))
            elif all(r["source"].startswith("INFERRED") for r in rows):
                res.append((label, "%s state %s on %s is INFERRED only (no ADR sentence)" % (
                    tgt.name, s, c["target_event"]), where))
    return res


# ---- quotes -----------------------------------------------------------------

def norm(text):
    return re.sub(r"\s+", " ", re.sub(r"[*`_]", "", text)).strip()


def adr_section(path, heading_path):
    """Text under the heading path ("Outer / Inner"), or None if not found."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    start, level = 0, 0
    for part in [p.strip() for p in heading_path.split(" / ")]:
        found = None
        for i in range(start, len(lines)):
            mh = re.match(r"(#{1,6})\s+(.*)$", lines[i])
            if mh and level and len(mh.group(1)) <= level and i > start:
                break
            if mh and norm(part) in norm(mh.group(2)):
                found, level = i, len(mh.group(1))
                break
        if found is None:
            return None
        start = found + 1
    end = len(lines)
    for i in range(start, len(lines)):
        mh = re.match(r"(#{1,6})\s+", lines[i])
        if mh and len(mh.group(1)) <= level:
            end = i
            break
    return "\n".join(lines[start:end])


def check_quote(docs, source, quote, where, errors):
    """Returns "adr", "inferred" or None (error recorded)."""
    if source.startswith("INFERRED"):
        if not quote:
            errors.append("%s: INFERRED row without a reason" % where)
            return None
        return "inferred"
    m = re.match(r"ADR-(\d{3}) §(.+)$", source)
    if not m:
        errors.append("%s: source %r is neither 'ADR-nnn §Heading' nor INFERRED" % (where, source))
        return None
    if not quote:
        errors.append("%s: ADR row without a quote" % where)
        return None
    if len(quote.split()) > MAX_QUOTE_WORDS:
        errors.append("%s: quote has %d words, limit %d" % (where, len(quote.split()), MAX_QUOTE_WORDS))
        return None
    if docs is None:
        return "adr"
    files = glob.glob(os.path.join(docs, "adr-%s-*.md" % m.group(1)))
    if len(files) != 1:
        errors.append("%s: %d files match adr-%s-*.md in %s" % (where, len(files), m.group(1), docs))
        return None
    section = adr_section(files[0], m.group(2))
    if section is None:
        errors.append("%s: heading %r not found in %s" % (where, m.group(2), files[0]))
        return None
    if norm(quote) not in norm(section):
        errors.append("%s: quote not found under %r in %s: %r" % (where, m.group(2), files[0], quote))
        return None
    return "adr"


# ---- report -----------------------------------------------------------------

def run(sm_dir, docs, out=print):
    """Prints the report; returns (findings, errors)."""
    errors = []
    machines, cross = load_dir(sm_dir, errors)
    findings = {}
    for name in sorted(machines):
        m = machines[name]
        n_adr = n_inf = 0
        for r in m.rows:
            kind = check_quote(docs, r["source"], r["quote"], "%s:%d" % (m.path, r["line"]), errors)
            n_adr += kind == "adr"
            n_inf += kind == "inferred"
        f = {
            "unreachable": check_unreachable(m),
            "dead_ends": check_dead_ends(m),
            "traps": check_traps(m),
            "nondeterminism": check_nondeterminism(m),
        }
        f["empty_live"], f["empty_terminal"] = check_empty_cells(m)
        findings[name] = f
        out("")
        out("== %s ==" % name)
        out("states: %s" % ", ".join(m.states()))
        out("terminal: %s" % (", ".join(sorted(m.terminal)) or "(none declared)"))
        out("events: %s" % ", ".join(m.events()))
        out("transitions: %d (ADR-quoted %d, INFERRED %d)" % (len(m.rows), n_adr, n_inf))
        out("unreachable: %s" % ("; ".join("%s (%s)" % x for x in f["unreachable"]) or "none"))
        out("dead ends: %s" % ("; ".join("%s (%s)" % x for x in f["dead_ends"]) or "none"))
        out("traps: %s" % (", ".join(f["traps"]) or "none"))
        if f["nondeterminism"]:
            for x in f["nondeterminism"]:
                out("nondeterminism: %s + %s: [%s] -> %s and [%s] -> %s (lines %d, %d)" % x)
        else:
            out("nondeterminism: none")
        cells = len(m.states()) * len(m.events())
        out("empty cells: %d of %d in live states, %d in terminal states" % (
            len(f["empty_live"]), cells, len(f["empty_terminal"])))
        by_state = {}
        for s, e in f["empty_live"]:
            by_state.setdefault(s, []).append(e)
        for s in m.states():
            if s in by_state:
                out("  %s: %s" % (s, ", ".join(by_state[s])))
        if f["empty_terminal"]:
            out("  (terminal) %s" % ", ".join("%s x %s" % x for x in f["empty_terminal"]))
    for c in cross:
        check_quote(docs, c["source"], c["quote"], "_cross.tsv:%d" % c["line"], errors)
    cross_res = check_cross(machines, cross)
    findings["_cross"] = cross_res
    out("")
    out("== cross-object rules (%d) ==" % len(cross))
    for label, problem, where in cross_res:
        out("%s: %s (%s)" % (label, problem, where))
    if not cross_res:
        out("none missing")
    out("")
    if errors:
        out("== input errors (%d) ==" % len(errors))
        for e in errors:
            out(e)
    else:
        out("input errors: none")
    return findings, errors


def mermaid(m):
    """A Mermaid stateDiagram of one machine. Refused creations ([*] to [*]) are
    left out: Mermaid cannot draw them. INFERRED transitions are marked."""
    def node(s):
        return s if s == INITIAL else re.sub(r"[^A-Za-z0-9_]", "_", s)

    lines = ["stateDiagram-v2"]
    for r in m.rows:
        if r["from"] == INITIAL and r["to"] == INITIAL:
            continue
        label = r["event"]
        if r["guard"]:
            label += " [%s]" % r["guard"]
        if r["source"].startswith("INFERRED"):
            label += " (inferred)"
        lines.append("    %s --> %s: %s" % (node(r["from"]), node(r["to"]), label))
    for s in sorted(m.terminal):
        lines.append("    %s --> [*]" % node(s))
    return "\n".join(lines)


FINDING_COLUMNS = ["id", "type", "adr_1", "section_1", "quote_1", "adr_2", "section_2",
                   "quote_2", "why", "sequence", "missing_events", "confidence", "known_as"]


def check_findings(path, docs, out=print):
    """Checks every quote of a findings table against the ADR text. Returns errors."""
    errors = []
    _, rows = read_table(path, FINDING_COLUMNS, errors)
    quotes, seen = 0, set()
    for r in rows:
        where = "%s:%d (%s)" % (path, r["line"], r["id"])
        if r["id"] in seen:
            errors.append("%s: id used twice" % where)
        seen.add(r["id"])
        if r["type"] not in ("A", "B", "C", "D"):
            errors.append("%s: type %r is not one of A, B, C, D" % (where, r["type"]))
        if r["type"] == "A" and not r["quote_2"]:
            errors.append("%s: a type A row needs both quotes" % where)
        if not r["quote_1"]:
            errors.append("%s: a row without a verbatim quote is dropped" % where)
        for n in ("1", "2"):
            if not r["quote_" + n]:
                continue
            source = "%s §%s" % (r["adr_" + n], r["section_" + n])
            quotes += check_quote(docs, source, r["quote_" + n], where + " quote " + n, errors) == "adr"
    out("findings: %d rows, %d quotes found verbatim under their headings" % (len(rows), quotes))
    if errors:
        out("== findings errors (%d) ==" % len(errors))
        for e in errors:
            out(e)
    else:
        out("findings errors: none")
    return errors


def self_test():
    here = os.path.relpath(os.path.dirname(os.path.abspath(__file__)))
    failures = []

    def expect(cond, what):
        log(("ok   " if cond else "FAIL ") + what)
        if not cond:
            failures.append(what)

    log("self test: planted defects in %s" % os.path.join(here, "testdata", "planted"))
    f, errors = run(os.path.join(here, "testdata", "planted"), None, out=lambda s: None)
    p = f.get("planted", {})
    expect(not errors, "planted table is well formed")
    expect(("orphan", "no incoming transition") in p.get("unreachable", []), "unreachable state 'orphan' reported")
    expect(("stuck", "no outgoing transition") in p.get("dead_ends", []), "dead end 'stuck' reported")
    expect(("spin", "only self loops") in p.get("dead_ends", []), "self-loop-only state 'spin' reported as dead end")
    expect(set(p.get("traps", [])) >= {"loop-a", "loop-b"}, "trap set {loop-a, loop-b} reported")
    expect("active" not in p.get("traps", []), "state 'active' (reaches terminal) is not a trap")
    nd = [(x[0], x[1]) for x in p.get("nondeterminism", [])]
    expect(("active", "use") in nd, "nondeterminism on active + use reported")
    expect(("active", "expire") not in nd, "disjoint guards on active + expire are not reported")
    expect(("active", "suspend") not in nd, "same-target rows on active + suspend are not reported")
    expect(("loop-a", "revoke") in p.get("empty_live", []), "empty cell loop-a x revoke reported")
    expect(("active", "revoke") not in p.get("empty_live", []), "filled cell active x revoke is not reported")
    cross = [x[1] for x in f.get("_cross", [])]
    expect(any("state loop-a has no transition on owner-suspended" in c for c in cross),
           "missing cross-object transition reported")
    expect(any("state active on owner-suspended is INFERRED only" in c for c in cross),
           "INFERRED-only cross-object transition reported")
    expect(any("object ghost has no TSV" in c for c in cross), "cross rule naming an unknown object reported")

    log("self test: clean table in %s" % os.path.join(here, "testdata", "clean"))
    f, errors = run(os.path.join(here, "testdata", "clean"), None, out=lambda s: None)
    c = f.get("clean", {})
    expect(not errors, "clean table is well formed")
    for key in ("unreachable", "dead_ends", "traps", "nondeterminism", "empty_live"):
        expect(not c.get(key), "clean table: no %s" % key)
    expect(not f.get("_cross"), "clean table: no cross-object problem")

    log("self test: quote checker")
    errs = []
    doc = os.path.join(here, "testdata", "docs")
    expect(check_quote(doc, "ADR-900 §Decision", "A revoked token is **denied** on the next request.", "t1", errs) == "adr",
           "verbatim quote under its heading accepted")
    expect(check_quote(doc, "ADR-900 §Decision", "A revoked token is allowed.", "t2", errs) is None,
           "altered quote refused")
    expect(check_quote(doc, "ADR-900 §Context", "A revoked token is denied on the next request.", "t3", errs) is None,
           "quote under the wrong heading refused")
    expect(check_quote(doc, "ADR-900 §Addendum / Decision", "Expiry is lazy.", "t4", errs) == "adr",
           "nested heading path accepted")
    expect(check_quote(doc, "ADR-900 §Decision", "Expiry is lazy.", "t5", errs) is None,
           "quote from a later section with the same heading name refused")
    expect(check_quote(doc, "INFERRED", "", "t6", errs) is None, "INFERRED without a reason refused")
    expect(check_quote(doc, "ADR-900 §Decision", " ".join(["w"] * 26), "t7", errs) is None, "26-word quote refused")

    log("self test: findings table")
    fe = check_findings(os.path.join(here, "testdata", "findings-planted.tsv"), doc, out=lambda s: None)
    expect(not any("(T-01)" in e for e in fe), "finding with a verbatim quote accepted")
    expect(any("(T-02)" in e for e in fe), "finding with an altered quote refused")
    expect(any("(T-03)" in e and "both quotes" in e for e in fe), "type A finding with one quote refused")
    expect(any("(T-04)" in e and "without a verbatim quote" in e for e in fe), "finding without a quote refused")
    expect(any("id used twice" in e for e in fe), "repeated finding id refused")
    expect(any("is not one of A, B, C, D" in e for e in fe), "unknown finding type refused")

    log("self test: diagram")
    machines, _ = load_dir(os.path.join(here, "testdata", "clean"), [])
    d = mermaid(machines["clean"])
    expect(d.startswith("stateDiagram-v2") and " --> [*]" in d and "[*] --> " in d,
           "diagram has a start and an end")

    if failures:
        log("self test FAILED: %d expectation(s)" % len(failures))
        return 1
    log("self test passed")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("sm_dir", nargs="?", help="directory with one TSV per object")
    ap.add_argument("--docs", default="docs", help="directory holding adr-nnn-*.md (default: docs)")
    ap.add_argument("--no-quotes", action="store_true", help="check quote length only, not the ADR text")
    ap.add_argument("--self-test", action="store_true", help="run the planted-defect self test")
    ap.add_argument("--mermaid", action="store_true", help="print one Mermaid stateDiagram per object and stop")
    ap.add_argument("--findings", metavar="TSV", help="check the quotes of a findings table instead of SM_DIR")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.findings:
        return 2 if check_findings(args.findings, args.docs) else 0
    if not args.sm_dir:
        ap.error("SM_DIR is required")
    if args.mermaid:
        errors = []
        machines, _ = load_dir(args.sm_dir, errors)
        for name in sorted(machines):
            print("\n### %s\n\n```mermaid\n%s\n```" % (name, mermaid(machines[name])))
        return 2 if errors else 0
    if args.no_quotes:
        log("quotes are NOT checked against the ADR files (--no-quotes)")
    _, errors = run(args.sm_dir, None if args.no_quotes else args.docs)
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
