package zapscenario

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Sequence is one input of the exporter.
type Sequence struct {
	ID          string
	Source      string // claim | model
	Origin      string
	Description string
	ClaimStatus string
	Word        []string
	// Expected is a claim's `expected` cell (allow|deny|code=N|probe=L|as=L),
	// held against the last step.
	Expected string
	// PerStep is the model's observation per symbol ("4xx/anon",
	// "2xx=admin/admin+stash"), held against every symbol's last step.
	PerStep []string
}

// ReadTSV reads tab-separated rows, skipping '#' lines and the header row
// (first non-comment row).
func ReadTSV(r io.Reader, cols int) ([][]string, error) {
	var rows [][]string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	header := true
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if header {
			header = false
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < cols {
			return nil, fmt.Errorf("row %q: %d columns, want %d", line, len(f), cols)
		}
		rows = append(rows, f)
	}
	return rows, sc.Err()
}

// ClaimSequences reads docs/fuzzing/adr-temporal-claims.tsv. Rows whose
// sequence is "NOT EXPRESSIBLE: ..." are returned as non-exportable.
func ClaimSequences(r io.Reader) ([]Sequence, []Skipped, error) {
	rows, err := ReadTSV(r, 8)
	if err != nil {
		return nil, nil, err
	}
	var seqs []Sequence
	var skipped []Skipped
	for _, f := range rows {
		id, adr, section, seq, expected, status := f[0], f[1], f[2], f[4], f[5], f[7]
		if rest, ok := strings.CutPrefix(seq, "NOT EXPRESSIBLE: "); ok {
			skipped = append(skipped, Skipped{ID: id, Source: "claim", Sequence: seq, Reason: "the claim table marks it not expressible in the replay driver: missing event: " + rest})
			continue
		}
		seqs = append(seqs, Sequence{ID: id, Source: "claim", Origin: id,
			Description: fmt.Sprintf("%s, %s: expect %s after the sequence", adr, section, expected),
			ClaimStatus: status, Word: strings.Fields(seq), Expected: expected})
	}
	return seqs, skipped, nil
}

// ModelSequences reads model-sequences.tsv: id, state, sequence, observations
// (separated by " | "), status (enforced | known-open).
func ModelSequences(r io.Reader) ([]Sequence, error) {
	rows, err := ReadTSV(r, 5)
	if err != nil {
		return nil, err
	}
	var seqs []Sequence
	for _, f := range rows {
		word := strings.Fields(f[2])
		obs := strings.Split(f[3], " | ")
		if len(obs) != len(word) {
			return nil, fmt.Errorf("%s: %d symbols but %d observations", f[0], len(word), len(obs))
		}
		seqs = append(seqs, Sequence{ID: f[0], Source: "model", Origin: f[1],
			Description: "access sequence to intended-model state " + f[1] + ": every step holds the model's status class and who-am-I label",
			ClaimStatus: f[4], Word: word, PerStep: obs})
	}
	return seqs, nil
}

// Skipped is a sequence the exporter refused, with the reason.
type Skipped struct{ ID, Source, Sequence, Reason string }

var obsRe = regexp.MustCompile(`^([0-9a-z]+)(?:=([^/]*))?/(.*)$`)

func observationExpect(obs string) (Expect, error) {
	m := obsRe.FindStringSubmatch(obs)
	if m == nil {
		return Expect{}, fmt.Errorf("observation %q: want class[=as]/probe", obs)
	}
	return Expect{StatusClass: m[1], As: m[2], Probe: m[3]}, nil
}

func claimExpect(expected string) (Expect, error) {
	var e Expect
	for term := range strings.SplitSeq(expected, ",") {
		k, v, _ := strings.Cut(term, "=")
		switch k {
		case "allow", "deny":
			e.Outcome = k
		case "code":
			var n int
			if _, err := fmt.Sscan(v, &n); err != nil {
				return e, fmt.Errorf("term %q: %w", term, err)
			}
			e.Status = n
		case "probe":
			e.Probe = v
		case "as":
			e.As = v
		default:
			return e, fmt.Errorf("unknown expectation term %q", term)
		}
	}
	return e, nil
}

// Export builds the scenario of one sequence, or reports why it cannot.
func Export(seq Sequence, c Conventions) (*Scenario, *Skipped, error) {
	if err := symbolsOf(seq.Word); err != nil {
		return nil, &Skipped{ID: seq.ID, Source: seq.Source, Sequence: strings.Join(seq.Word, " "), Reason: err.Error()}, nil
	}
	sc := &Scenario{Schema: SchemaVersion, ID: seq.ID, Source: seq.Source, Origin: seq.Origin,
		Description: seq.Description, ClaimStatus: seq.ClaimStatus, Sequence: seq.Word,
		Audit: AuditNote, Conventions: c, Principals: principals()}
	for i, sym := range seq.Word {
		steps, _ := stepsFor(sym, c)
		if len(steps) == 0 {
			return nil, nil, fmt.Errorf("%s: symbol %s has no steps", seq.ID, sym)
		}
		for j := range steps {
			steps[j].Symbol = sym
		}
		last := &steps[len(steps)-1]
		if seq.PerStep != nil {
			e, err := observationExpect(seq.PerStep[i])
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", seq.ID, err)
			}
			last.Expect = e
		}
		if seq.Expected != "" && i == len(seq.Word)-1 {
			e, err := claimExpect(seq.Expected)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", seq.ID, err)
			}
			last.Expect = e
		}
		sc.Steps = append(sc.Steps, steps...)
	}
	for i := range sc.Steps {
		sc.Steps[i].N = i + 1
	}
	for _, s := range seq.Word {
		if s == "login-bad" || s == "mfa-fail" {
			sc.Preconditions = append(sc.Preconditions, "account lockout is 2 failed password attempts (the learner pins it); with a default policy a lockout-dependent step expects a different class")
			break
		}
	}
	return sc, nil, nil
}

// Output is the generated file set: name -> content.
type Output map[string][]byte

// ManifestName is the manifest of sequences that could not be exported.
const ManifestName = "NON-EXPORTABLE.tsv"

// Generate builds every scenario file plus the non-exportable manifest.
func Generate(claims, model io.Reader, c Conventions) (Output, error) {
	cs, skipped, err := ClaimSequences(claims)
	if err != nil {
		return nil, err
	}
	ms, err := ModelSequences(model)
	if err != nil {
		return nil, err
	}
	out := Output{}
	for _, s := range append(cs, ms...) {
		sc, sk, err := Export(s, c)
		if err != nil {
			return nil, err
		}
		if sk != nil {
			skipped = append(skipped, *sk)
			continue
		}
		b, err := json.MarshalIndent(sc, "", "  ")
		if err != nil {
			return nil, err
		}
		out[s.ID+".json"] = append(b, '\n')
	}
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].ID < skipped[j].ID })
	var m strings.Builder
	m.WriteString("# Sequences that cannot be exported as HTTP scenarios. Generated by the exporter: do not edit.\n")
	m.WriteString("id\tsource\tsequence\treason\n")
	for _, s := range skipped {
		fmt.Fprintf(&m, "%s\t%s\t%s\t%s\n", s.ID, s.Source, s.Sequence, s.Reason)
	}
	out[ManifestName] = []byte(m.String())
	return out, nil
}

// ParseScenario decodes one scenario file, rejecting unknown fields and a
// wrong schema version.
func ParseScenario(b []byte) (*Scenario, error) {
	var sc Scenario
	dec := json.NewDecoder(bytes.NewReader(b)) // nosemgrep: keyorix-unbounded-json-decoder -- b is an in-memory scenario file already read by the caller, not a stream; the decoder is only used for DisallowUnknownFields
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sc); err != nil {
		return nil, err
	}
	if sc.Schema != SchemaVersion {
		return nil, fmt.Errorf("schema %q, want %q", sc.Schema, SchemaVersion)
	}
	for _, st := range sc.Steps {
		if err := checkStep(st); err != nil {
			return nil, fmt.Errorf("step %d: %w", st.N, err)
		}
	}
	return &sc, nil
}

// placeholderKinds is every kind the runner substitutes. Anything else (for
// example TOTPSECRET, the MFA seed the live environment holds) is refused, so a
// kind that merely resolves from the environment can never reach a request.
var placeholderKinds = map[string]bool{
	"CAPTURE": true, "SEQ": true, "USER": true, "ID": true,
	"TOKEN": true, "PASSWORD": true, "BADPASSWORD": true, "NEWPASSWORD": true,
	"TOTP": true, "BADTOTP": true,
}

// pathPlaceholderOK is the allowlist for a path, which ends up in URLs, access
// logs, proxy history and error text: identifiers only. A CAPTURE qualifies
// only when its name ends in _id; other captures hold session cookies, PATs and
// MFA challenges.
func pathPlaceholderOK(kind, name string) bool {
	switch kind {
	case "ID", "USER", "SEQ":
		return true
	case "CAPTURE":
		return strings.HasSuffix(name, "_id")
	}
	return false
}

// checkPlaceholders refuses a placeholder kind the runner does not define in s.
func checkPlaceholders(field, s string) error {
	for _, g := range phRe.FindAllStringSubmatch(s, -1) {
		if !placeholderKinds[g[1]] {
			return fmt.Errorf("%s: unknown placeholder kind %s", field, g[1])
		}
	}
	return nil
}

// checkStep rejects what the runner cannot send safely. The path must start
// with "/" (base+path with a path like "@host/x" would address another host
// and carry the substituted secrets there), may hold only identifier
// placeholders, no field may hold a placeholder kind the runner does not
// define, and the jar must be one of the runner's own.
func checkStep(st Step) error {
	if !strings.HasPrefix(st.Path, "/") {
		return fmt.Errorf("path %q does not start with /", st.Path)
	}
	fields := []struct{ name, val string }{{"path", st.Path}, {"body", st.Body}, {"bearer", st.Bearer}}
	for k, v := range st.Cookies {
		fields = append(fields, struct{ name, val string }{"cookie " + k, v})
	}
	for _, f := range fields {
		if err := checkPlaceholders(f.name, f.val); err != nil {
			return err
		}
	}
	for _, g := range phRe.FindAllStringSubmatch(st.Path, -1) {
		if !pathPlaceholderOK(g[1], g[2]) {
			return fmt.Errorf("path %q: placeholder %s is not allowed in a path (only ID, USER, SEQ and CAPTURE names ending _id are); a secret placeholder belongs in body, bearer or cookies", st.Path, g[0])
		}
	}
	switch st.Jar {
	case "", "main", "other":
	default:
		return fmt.Errorf("jar %q, want main, other or empty", st.Jar)
	}
	return nil
}
