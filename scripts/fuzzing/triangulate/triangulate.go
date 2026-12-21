// Package triangulate lists every pairwise disagreement between the four
// descriptions of what the auth and session machinery should do:
//
//	adr      the ADR temporal-claims table (docs/fuzzing/adr-temporal-claims.tsv)
//	intended the hand-written model (server/http/auth_fsm_intended_test.go),
//	         plain and with the reviewed amendments ("reviewed")
//	formal   the TLA+ and SMT models under docs/formal
//	learned  the committed snapshot of the learned automaton
//	         (server/http/testdata/auth_fsm_snapshot.json), plus the reviewed
//	         property list (server/http/testdata/auth_fsm_properties.json)
//
// Each disagreement has a stable ID. Allow-list rows (docs/fuzzing/
// triangulation-allow.d) carry a class and a reason; Lint fails on a
// disagreement with no row and on a row with no disagreement.
//
// What this does NOT verify: that any side is right (that is the class column
// of docs/fuzzing/triangulation.md, decided by reading code); anything the
// learner never reached; time (no machine has a clock); the real server (the
// learned side is the committed snapshot, not a fresh learn); the formal
// models' truth (TLC and z3 are not run here, only their text is read).
package triangulate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
)

// Disagreement is one place two sources differ.
type Disagreement struct {
	ID      string // stable key, used by the allow-list
	Pair    string // e.g. "intended~learned"
	Subject string
	SideA   string // what the first source of Pair says
	SideB   string
	Witness string // replay word, when there is one
}

func sha8(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:4])
}

// Classify says whether an output is an accepted step (class 2xx).
func Classify(intended, learned string) mealy.Kind {
	acc := func(o string) bool { return strings.HasPrefix(o, "2") }
	switch {
	case acc(learned) && !acc(intended):
		return mealy.ExtraTransition
	case !acc(learned) && acc(intended):
		return mealy.MissingTransition
	}
	return mealy.DifferentOutput
}

// MachineDiffs lists the differences between two machines over one alphabet.
// "left" (named ln) plays the learned role of mealy.Diff, "right" (rn) the
// intended role; by convention left is the learned snapshot.
// Transition differences are grouped by (kind, input, answer class on each
// side): the same disagreement seen from many state variants is one row whose
// subject says how many variants and shows the shortest witness. State
// differences are one row per side whose ID carries the count, so a change in
// either count surfaces as a new disagreement.
func MachineDiffs(pair, ln, rn string, left, right *mealy.Machine) ([]Disagreement, error) {
	diffs, err := mealy.Diff(left, right, Classify)
	if err != nil {
		return nil, err
	}
	class := func(o string) string { c, _, _ := strings.Cut(o, "/"); return c }
	var out []Disagreement
	idx := map[string]int{}
	variants := map[string]int{}
	extra, missing := 0, 0
	var extraW, missingW string
	for _, d := range diffs {
		w := mealy.Words(left.Inputs, d.Word)
		switch d.Kind {
		case mealy.ExtraState:
			if extra == 0 {
				extraW = w
			}
			extra++
		case mealy.MissingState:
			if missing == 0 {
				missingW = w
			}
			missing++
		default:
			sym := left.Inputs[d.Word[len(d.Word)-1]]
			id := fmt.Sprintf("%s:%s:%s:%s>%s", pair, d.Kind, sym, class(d.Intended), class(d.Learned))
			variants[id] += d.Count
			if i, ok := idx[id]; ok {
				if len(d.Word) < len(strings.Fields(out[i].Witness)) {
					out[i].Witness = w
				}
				continue
			}
			idx[id] = len(out)
			out = append(out, Disagreement{
				ID: id, Pair: pair, SideA: ln + " says " + d.Learned,
				SideB: rn + " says " + d.Intended + " [" + d.Source + "]", Witness: w,
				Subject: fmt.Sprintf("%s on %s (%s says %s, %s says %s)", d.Kind, sym, rn, class(d.Intended), ln, class(d.Learned)),
			})
		}
	}
	for i := range out {
		out[i].Subject += fmt.Sprintf("; %d state pairs, shortest witness %q", variants[out[i].ID], out[i].Witness)
	}
	if extra > 0 {
		out = append(out, Disagreement{ID: fmt.Sprintf("%s:extra-states:%d", pair, extra), Pair: pair,
			Subject: fmt.Sprintf("%d reachable states of %s that no %s state is equivalent to (first witness %q)", extra, ln, rn, extraW),
			SideA:   ln + " distinguishes them", SideB: rn + " does not", Witness: extraW})
	}
	if missing > 0 {
		out = append(out, Disagreement{ID: fmt.Sprintf("%s:missing-states:%d", pair, missing), Pair: pair,
			Subject: fmt.Sprintf("%d reachable states of %s that no %s state is equivalent to (first witness %q)", missing, rn, ln, missingW),
			SideA:   ln + " does not distinguish them", SideB: rn + " does", Witness: missingW})
	}
	return out, nil
}

// Claim is one ADR temporal claim.
type Claim struct {
	ID, Quote, Sequence, Expected, Status string
}

func (c Claim) word(m *mealy.Machine) ([]int, error) { return mealy.ParseWord(m.Inputs, c.Sequence) }

// ClaimDiffs holds each expressible claim against a machine. check decides
// whether an observation satisfies the expected terms (the test passes the
// replay's own adrCheck). Claims with only code= terms are skipped, as in the
// existing intended-model crosscheck; skipped counts those and the claims
// whose word leaves the alphabet.
func ClaimDiffs(pair string, m *mealy.Machine, claims []Claim, check func(expected, obs string) error) (dis []Disagreement, agree, skipped int) {
	for _, c := range claims {
		if strings.HasPrefix(c.Sequence, "NOT EXPRESSIBLE") {
			skipped++
			continue
		}
		word, err := c.word(m)
		if err != nil {
			skipped++
			continue
		}
		var terms []string
		for t := range strings.SplitSeq(c.Expected, ",") {
			if !strings.HasPrefix(t, "code=") {
				terms = append(terms, t)
			}
		}
		if len(terms) == 0 {
			skipped++
			continue
		}
		outs, _ := m.Run(word)
		last := outs[len(outs)-1]
		if err := check(strings.Join(terms, ","), last); err != nil {
			dis = append(dis, Disagreement{
				ID: "claim:" + pair + ":" + c.ID, Pair: pair, Subject: c.ID + " " + c.Quote,
				SideA: fmt.Sprintf("ADR row expects %s (status %s)", c.Expected, c.Status),
				SideB: fmt.Sprintf("model output %s", last), Witness: c.Sequence,
			})
			continue
		}
		agree++
	}
	return
}

// PropertyDiffs holds the reviewed properties against two machines and lists
// those whose verdict differs. Properties about another machine (Machine set)
// are skipped.
func PropertyDiffs(pair, an, bn string, a, b *mealy.Machine, pf *mealy.PropertyFile) ([]Disagreement, error) {
	var out []Disagreement
	for _, p := range pf.Properties {
		if p.Machine != "" {
			continue
		}
		ra, err := mealy.CheckProperty(a, pf.Label, p)
		if err != nil {
			return nil, fmt.Errorf("%s on left: %w", p.ID, err)
		}
		rb, err := mealy.CheckProperty(b, pf.Label, p)
		if err != nil {
			return nil, fmt.Errorf("%s on right: %w", p.ID, err)
		}
		if ra.Holds == rb.Holds {
			continue
		}
		verdict := func(r mealy.PropertyResult, m *mealy.Machine) string {
			if r.Holds {
				return "holds"
			}
			return "violated, replay " + mealy.Words(m.Inputs, r.Replay)
		}
		w := ""
		if !ra.Holds {
			w = mealy.Words(a.Inputs, ra.Replay)
		} else {
			w = mealy.Words(b.Inputs, rb.Replay)
		}
		out = append(out, Disagreement{
			ID: "prop:" + pair + ":" + p.ID, Pair: pair, Subject: "property " + p.ID + ": " + p.Says,
			SideA: an + " " + verdict(ra, a), SideB: bn + " " + verdict(rb, b), Witness: w,
		})
	}
	return out, nil
}

var boundRE = regexp.MustCompile(`(?i)\b\d+-(?:second|minute|hour|day)\b|\bdefault \d+[smhd]\b`)
var clockRE = regexp.MustCompile(`\bclock-\d+[smh]\b`)

// BoundDiffs lists each time bound an ADR claim states (in its quote or as a
// clock-* step in its sequence) against a machine that has no clock symbol:
// the bound is stated and cannot be checked there.
func BoundDiffs(pair string, m *mealy.Machine, claims []Claim) []Disagreement {
	hasClock := slices.ContainsFunc(m.Inputs, func(s string) bool { return strings.HasPrefix(s, "clock-") })
	if hasClock {
		return nil
	}
	seen := map[string][]string{}
	for _, c := range claims {
		for _, b := range boundRE.FindAllString(c.Quote, -1) {
			seen[strings.ToLower(b)] = append(seen[strings.ToLower(b)], c.ID)
		}
		for _, b := range clockRE.FindAllString(c.Sequence, -1) {
			seen[b] = append(seen[b], c.ID)
		}
	}
	var out []Disagreement
	for _, b := range slices.Sorted(mapsKeys(seen)) {
		ids := slices.Compact(seen[b])
		out = append(out, Disagreement{
			ID: "bound:" + pair + ":" + strings.ReplaceAll(b, " ", "_"), Pair: pair,
			Subject: "time bound " + b, SideA: "ADR rows " + strings.Join(ids, ",") + " state or drive it",
			SideB: "model has no clock symbol; the bound is not representable",
		})
	}
	return out
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// Formal is what is read from docs/formal/owed-audit: the invariants and
// properties each non-bug TLC configuration checks and the operators the spec
// defines.
type Formal struct {
	Defined map[string]bool     // operators defined in OwedAudit.tla
	Checked map[string][]string // config file -> names checked
	Pending map[string]bool     // config files that set PendingFault = TRUE
}

var defRE = regexp.MustCompile(`(?m)^([A-Z][A-Za-z0-9]*) *==`)

// LoadFormal reads the TLA+ specification and every configuration.
func LoadFormal(dir string) (*Formal, error) {
	spec, err := os.ReadFile(filepath.Join(dir, "OwedAudit.tla")) // #nosec G304 -- fixed repo path
	if err != nil {
		return nil, err
	}
	f := &Formal{Defined: map[string]bool{}, Checked: map[string][]string{}, Pending: map[string]bool{}}
	for _, m := range defRE.FindAllStringSubmatch(string(spec), -1) {
		f.Defined[m[1]] = true
	}
	cfgs, err := filepath.Glob(filepath.Join(dir, "*.cfg"))
	if err != nil {
		return nil, err
	}
	for _, p := range cfgs {
		b, err := os.ReadFile(p) // #nosec G304 -- listed by Glob
		if err != nil {
			return nil, err
		}
		name := filepath.Base(p)
		section := false
		for line := range strings.SplitSeq(string(b), "\n") {
			line = strings.TrimSpace(line)
			switch {
			case line == "INVARIANTS" || line == "PROPERTIES":
				section = true
			case line == "" || strings.HasPrefix(line, `\*`):
			case strings.HasPrefix(line, "PendingFault") && strings.Contains(line, "TRUE"):
				f.Pending[name] = true
				section = false
			case strings.ToUpper(line) == line && !strings.ContainsAny(line, " ="):
				section = false
			case section && !strings.ContainsAny(line, " ="):
				f.Checked[name] = append(f.Checked[name], line)
			default:
				section = false
			}
		}
	}
	return f, nil
}

// MapRow ties one ADR claim to the formal element that models it.
type MapRow struct{ Claim, Element, Note string }

// LoadMap reads docs/fuzzing/triangulation-formal-map.tsv (claim, element, note;
// element is tla:<Operator>, smt:<section> or "none").
func LoadMap(path string) ([]MapRow, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed repo path
	if err != nil {
		return nil, err
	}
	var rows []MapRow
	for line := range strings.SplitSeq(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			return nil, fmt.Errorf("%s: want 3 columns, got %d in %q", path, len(f), line)
		}
		rows = append(rows, MapRow{f[0], f[1], f[2]})
	}
	return rows, nil
}

// FormalDiffs compares the formal models with the ADR claim table through the
// map. A map row naming an operator the spec does not define is an error (the
// map rotted), not a disagreement. smtSections are the section letters
// SPEC.md defines.
func FormalDiffs(f *Formal, rows []MapRow, claims []Claim, smtSections map[string]bool) ([]Disagreement, error) {
	byID := map[string]Claim{}
	for _, c := range claims {
		byID[c.ID] = c
	}
	mapped := map[string]bool{}
	checkedAnywhere := map[string]bool{}
	for _, names := range f.Checked {
		for _, n := range names {
			checkedAnywhere[n] = true
		}
	}
	var out []Disagreement
	for _, r := range rows {
		c, ok := byID[r.Claim]
		if !ok {
			return nil, fmt.Errorf("map row names claim %s, which the table does not have", r.Claim)
		}
		switch {
		case r.Element == "none":
			out = append(out, Disagreement{
				ID: "formal:adr-only:" + r.Claim, Pair: "adr~formal", Subject: r.Claim + " " + c.Quote,
				SideA: "ADR states it", SideB: "no formal element models it: " + r.Note,
			})
			continue
		case strings.HasPrefix(r.Element, "smt:"):
			if !smtSections[strings.TrimPrefix(r.Element, "smt:")] {
				return nil, fmt.Errorf("map row %s: SPEC.md has no section %s", r.Claim, r.Element)
			}
			continue
		case strings.HasPrefix(r.Element, "tla:"):
			op := strings.TrimPrefix(r.Element, "tla:")
			if !f.Defined[op] {
				return nil, fmt.Errorf("map row %s: OwedAudit.tla defines no %s", r.Claim, op)
			}
			mapped[op] = true
			var missing []string
			for cfg := range f.Pending {
				if !seededConfig(cfg) && !slices.Contains(f.Checked[cfg], op) {
					missing = append(missing, cfg)
				}
			}
			slices.Sort(missing)
			if !checkedAnywhere[op] {
				out = append(out, Disagreement{
					ID: "formal:never-checked:" + r.Claim + ":" + op, Pair: "adr~formal",
					Subject: r.Claim + " " + c.Quote, SideA: "ADR states it",
					SideB: op + " is defined but no configuration checks it",
				})
			}
			for _, cfg := range missing {
				out = append(out, Disagreement{
					ID: "formal:cfg-drops:" + r.Claim + ":" + op + ":" + cfg, Pair: "adr~formal",
					Subject: r.Claim + " " + c.Quote, SideA: "ADR states it (mapped to " + op + ")",
					SideB: cfg + " models the pending-fault case and does not check " + op,
				})
			}
		default:
			return nil, fmt.Errorf("map row %s: element %q is not tla:, smt: or none", r.Claim, r.Element)
		}
	}
	// Formal-only: invariants and properties some configuration checks that no
	// map row ties to an ADR claim; one row, the ID carries a hash of the names.
	var only []string
	for _, op := range slices.Sorted(mapsKeys(checkedAnywhere)) {
		if op != "TypeOK" && !mapped[op] {
			only = append(only, op)
		}
	}
	if len(only) > 0 {
		out = append(out, Disagreement{
			ID: "formal:formal-only:" + sha8(strings.Join(only, ",")), Pair: "adr~formal",
			Subject: "invariants checked with no ADR claim row citing them: " + strings.Join(only, ", "),
			SideA:   "no claim row in the ADR table", SideB: "checked by TLC configurations",
		})
	}
	return out, nil
}

// seededConfig reports a configuration that exists to show a seeded bug or an
// exploration (docs/formal/owed-audit/README.md, "Configurations and
// verdicts"): it is expected to violate something and says nothing about the
// ADR claims.
func seededConfig(cfg string) bool {
	return strings.HasPrefix(cfg, "bug_") || strings.HasPrefix(cfg, "explore_") || cfg == "pendingfault_silent.cfg" || cfg == "pendingfault_gap.cfg"
}

// Allow is one allow-list row.
type Allow struct{ ID, Class, Reason string }

// Classes are the allowed values of an allow-list row's class.
var Classes = []string{"ADR-STALE", "MODEL-WRONG", "CODE-WRONG", "LEARNER-ARTEFACT", "UNCLEAR"}

// LoadAllow reads a directory of one-row files (id, class, reason).
func LoadAllow(dir string) (map[string]Allow, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		return nil, err
	}
	out := map[string]Allow{}
	for _, p := range files {
		b, err := os.ReadFile(p) // #nosec G304 -- listed by Glob
		if err != nil {
			return nil, err
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.SplitN(line, "\t", 3)
			if len(f) != 3 || strings.TrimSpace(f[2]) == "" || !slices.Contains(Classes, f[1]) {
				return nil, fmt.Errorf("%s: want id<TAB>class<TAB>reason with class in %v, got %q", p, Classes, line)
			}
			if _, dup := out[f[0]]; dup {
				return nil, fmt.Errorf("%s: duplicate id %s", p, f[0])
			}
			out[f[0]] = Allow{f[0], f[1], f[2]}
		}
	}
	return out, nil
}

// Lint returns the disagreements without an allow row and the allow rows
// without a disagreement, both sorted. Duplicate IDs among the disagreements
// are reported as unlisted-with-suffix so a collision cannot hide one.
func Lint(dis []Disagreement, allow map[string]Allow) (unlisted, stale []string) {
	seen := map[string]bool{}
	for _, d := range dis {
		if seen[d.ID] {
			unlisted = append(unlisted, "duplicate id "+d.ID)
		}
		seen[d.ID] = true
		if _, ok := allow[d.ID]; !ok {
			unlisted = append(unlisted, d.ID)
		}
	}
	for id := range allow {
		if !seen[id] {
			stale = append(stale, id)
		}
	}
	sort.Strings(unlisted)
	sort.Strings(stale)
	return
}

// Counts returns the number of disagreements per class and per pair.
func Counts(dis []Disagreement, allow map[string]Allow) (byClass, byPair map[string]int) {
	byClass, byPair = map[string]int{}, map[string]int{}
	for _, d := range dis {
		c := "UNLISTED"
		if a, ok := allow[d.ID]; ok {
			c = a.Class
		}
		byClass[c]++
		byPair[d.Pair]++
	}
	return
}

// LoadClaims reads the ADR temporal-claims table.
func LoadClaims(path string) ([]Claim, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed repo path
	if err != nil {
		return nil, err
	}
	var out []Claim
	header := true
	for line := range strings.SplitSeq(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if header {
			header = false
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 8 {
			return nil, fmt.Errorf("%s: want 8 columns, got %d", path, len(f))
		}
		out = append(out, Claim{ID: f[0], Quote: f[3], Sequence: f[4], Expected: f[5], Status: f[7]})
	}
	return out, nil
}

// CheckTerms decides an observation "<class>[=<principal>]/<probe>" against
// comma-separated expected terms allow, deny, probe=<label>, as=<label>. It
// mirrors the replay's adrCheck for those terms (not code=NNN); the test in
// server/http passes adrCheck itself, so this one is used by the command only.
func CheckTerms(expected, obs string) error {
	class, probe, _ := strings.Cut(obs, "/")
	class, as, _ := strings.Cut(class, "=")
	for term := range strings.SplitSeq(expected, ",") {
		k, v, _ := strings.Cut(term, "=")
		switch {
		case term == "allow" && class != "2xx":
			return fmt.Errorf("want allow, got %s", class)
		case term == "deny" && class == "2xx":
			return fmt.Errorf("want deny, got %s", class)
		case k == "probe" && probe != v:
			return fmt.Errorf("want probe %s, got %s", v, probe)
		case k == "as" && as != v:
			return fmt.Errorf("want as %s, got %s", v, as)
		}
	}
	return nil
}
