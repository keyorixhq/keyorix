// Package main emits fuzz seeds derived from the specification instead of from
// the code (SEEDS-ENRICH-1): SMT witnesses, the event sequences of the ADR
// temporal claims, and the transition cover of a small access model.
// docs/fuzzing/seed-enrichment.md names the targets and encodings.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
)

// MaxSeedBytes bounds one seed file.
const MaxSeedBytes = 4096

// Seed is one corpus entry: the package directory and target it belongs to,
// the source it was derived from, and the argument lines of the
// `go test fuzz v1` file (one per f.Add argument, already encoded).
type Seed struct {
	Dir    string
	Target string
	Source string
	Args   []string
}

// File renders the seed as a `go test fuzz v1` corpus file.
func (s Seed) File() []byte {
	return []byte("go test fuzz v1\n" + strings.Join(s.Args, "\n") + "\n")
}

// Name is derived from the content, so the same inputs give the same name.
func (s Seed) Name() string {
	sum := sha256.Sum256(s.File())
	return "spec-" + s.Source + "-" + hex.EncodeToString(sum[:])[:12]
}

func bytesArg(b []byte) string  { return "[]byte(" + strconv.Quote(string(b)) + ")" }
func stringArg(s string) string { return "string(" + strconv.Quote(s) + ")" }
func uint8Arg(v uint8) string   { return "uint8(" + strconv.Itoa(int(v)) + ")" }

const (
	rulesDir = "internal/core/rules"
	httpDir  = "server/http"
)

// Generate returns every seed from the repository at root, sorted and
// de-duplicated by (dir, target, content).
func Generate(root string) ([]Seed, error) {
	var all []Seed
	smt, err := smtSeeds(filepath.Join(root, "docs/formal/smt-decisions/witnesses.json"))
	if err != nil {
		return nil, err
	}
	adr, err := adrSeeds(filepath.Join(root, "docs/fuzzing/adr-temporal-claims.tsv"))
	if err != nil {
		return nil, err
	}
	all = append(all, smt...)
	all = append(all, adr...)
	all = append(all, coverSeeds()...)

	seen := map[string]bool{}
	var out []Seed
	for _, s := range all {
		k := s.Dir + "/" + s.Target + "/" + s.Name()
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Dir != b.Dir {
			return a.Dir < b.Dir
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Name() < b.Name()
	})
	return out, nil
}

// --- source (a): SMT witnesses ---------------------------------------------

type witnessFile struct {
	CIDR []struct {
		ID      string   `json:"id"`
		Entries []string `json:"entries"`
	} `json:"cidr"`
	Decode []struct {
		ID     string `json:"id"`
		Column string `json:"column"`
	} `json:"decode"`
	Normalize []struct {
		ID    string `json:"id"`
		Entry string `json:"entry"`
	} `json:"normalize"`
	PAT []struct {
		ID          string `json:"id"`
		Permission  string `json:"permission"`
		Project     int    `json:"project"`
		Environment int    `json:"environment"`
		Restriction struct {
			Permissions []string `json:"permissions"`
			Project     int      `json:"project"`
			Environment int      `json:"environment"`
		} `json:"restriction"`
	} `json:"pat"`
}

// patVocab mirrors patFuzzVocab in
// internal/core/rules/pat_authz_metamorphic_fuzz_test.go; TestPATVocabMatches
// fails when the two drift.
var patVocab = []string{
	"secrets.read", "secrets.write", "secrets.*", "users.read", "users.*",
	"*", "secrets.", "admin.delete", "projects.list", "a.b.c", "", ".*",
}

// maxPATSeeds caps the FuzzPATRestrictionAllows seeds.
const maxPATSeeds = 80

func smtSeeds(path string) ([]Seed, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-named spec file of this generator
	if err != nil {
		return nil, err
	}
	var w witnessFile
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []Seed
	for _, d := range w.Decode {
		for _, t := range []string{"FuzzDecodePATScopes", "FuzzDecodePATCIDRs"} {
			out = append(out, Seed{rulesDir, t, "smt", []string{stringArg(d.Column)}})
		}
	}
	// Each distinct allow-list of the CIDR witnesses, and each stored entry of
	// the normalisation witnesses, as a stored column.
	lists := map[string][]string{}
	for _, c := range w.CIDR {
		b, _ := json.Marshal(c.Entries)
		lists[string(b)] = c.Entries
	}
	for _, n := range w.Normalize {
		b, _ := json.Marshal([]string{n.Entry})
		lists[string(b)] = []string{n.Entry}
	}
	for col := range lists {
		out = append(out, Seed{rulesDir, "FuzzDecodePATCIDRs", "smt", []string{stringArg(col)}})
	}
	n := 0
	for _, p := range w.PAT {
		if n >= maxPATSeeds {
			break
		}
		b, ok := encodePATAllows(p.Restriction.Permissions, p.Restriction.Project, p.Restriction.Environment, p.Permission, p.Project, p.Environment)
		if !ok {
			continue
		}
		out = append(out, Seed{rulesDir, "FuzzPATRestrictionAllows", "smt", []string{bytesArg(b)}})
		n++
	}
	return out, nil
}

// encodePATAllows writes the byte program checkPATAllowsAlgebra reads: count,
// permissions, project, environment, query permission, query project, query
// environment. A string outside the vocabulary becomes a raw token (at most 6
// bytes); a witness that does not fit the encoding is skipped.
func encodePATAllows(perms []string, proj, env int, qperm string, qproj, qenv int) ([]byte, bool) {
	if len(perms) > 8 || proj < 0 || proj > 3 || env < 0 || env > 3 || qproj < 0 || qproj > 3 || qenv < 0 || qenv > 3 {
		return nil, false
	}
	var b []byte
	str := func(s string) bool {
		if i := slices.Index(patVocab, s); i >= 0 {
			b = append(b, 1, byte(i)) // #nosec G115 -- i indexes patVocab, a short fixed vocabulary
			return true
		}
		if len(s) > 6 {
			return false
		}
		b = append(b, 0, byte(len(s))) // #nosec G115 -- len(s) <= 6, checked above
		b = append(b, s...)
		return true
	}
	b = append(b, byte(len(perms))) // #nosec G115 -- len(perms) <= 8, checked at entry
	for _, p := range perms {
		if !str(p) {
			return nil, false
		}
	}
	b = append(b, byte(proj), byte(env))
	if !str(qperm) {
		return nil, false
	}
	b = append(b, byte(qproj), byte(qenv))
	return b, true
}

// --- source (b): ADR temporal claims ---------------------------------------

// Mutation kinds of FuzzADRTemporalSequence (server/http/adr_temporal_fuzz_test.go).
const (
	mutReorder = iota
	mutCacheExpire
	mutClock
	mutDuplicate
	mutConcurrent
)

// adrSeeds emits one seed per (enforced claim, mutation kind) the mutation
// applies to. The row byte is the claim's index among the enforced rows in
// table order, as FuzzADRTemporalSequence selects it.
func adrSeeds(path string) ([]Seed, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-named spec file of this generator
	if err != nil {
		return nil, err
	}
	var out []Seed
	row := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "id\t") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 8 {
			return nil, fmt.Errorf("%s: row %q has %d columns, want 8", path, f[0], len(f))
		}
		if f[7] != "enforced" {
			continue
		}
		last := len(strings.Fields(f[4])) - 1
		n := last + 1
		for kind := range 5 {
			var i, j int
			switch kind {
			case mutReorder:
				if last < 2 {
					continue
				}
				i, j = 0, last-1
			case mutCacheExpire, mutClock, mutDuplicate:
				if last < 1 {
					continue
				}
				i = last - 1
			case mutConcurrent:
				if last-n/2 < 2 {
					continue
				}
			}
			if row > 255 {
				return nil, fmt.Errorf("%s: more than 256 enforced rows", path)
			}
			out = append(out, Seed{httpDir, "FuzzADRTemporalSequence", "adr", []string{
				uint8Arg(uint8(row)), uint8Arg(uint8(kind)), uint8Arg(uint8(i)), uint8Arg(uint8(j)), // #nosec G115 -- row <= 255 is checked above; kind < 5; i and j are step indexes of a short claim sequence
			}})
		}
		row++
	}
	return out, nil
}

// --- source (c): transition cover of an access model -----------------------

// Operations of FuzzKeyorixHTTPAPISequence and FuzzConcurrentOpsLinearizable.
const (
	opGrant = iota
	opRevoke
	opRead
)

// accessModel is the abstraction both targets check: principal 0's read access
// to two projects. A project is none (never granted), granted, or revoked
// after a grant; a read answers allow only while granted. State s = 3*a + b
// for the states of project A and B; inputs are (op, project).
func accessModel() *mealy.Machine {
	inputs := []string{"grant-A", "revoke-A", "read-A", "grant-B", "revoke-B", "read-B"}
	m := &mealy.Machine{Inputs: inputs}
	for s := range 9 {
		st := [2]int{s / 3, s % 3}
		next := make([]int, len(inputs))
		out := make([]string, len(inputs))
		for in := range inputs {
			p, op := in/3, in%3
			cur := st
			out[in] = "ok"
			switch op {
			case opGrant:
				cur[p] = 1
			case opRevoke:
				if cur[p] == 1 {
					cur[p] = 2
				}
			case opRead:
				out[in] = map[bool]string{true: "allow", false: "deny"}[cur[p] == 1]
			}
			next[in] = cur[0]*3 + cur[1]
		}
		m.Next = append(m.Next, next)
		m.Out = append(m.Out, out)
	}
	return m
}

// transitionCover returns, for every reachable state and input, the shortest
// access word of the state followed by the input, in state and input order.
func transitionCover(m *mealy.Machine) [][]int {
	access := make([][]int, m.NumStates())
	seen := make([]bool, m.NumStates())
	seen[m.Init] = true
	access[m.Init] = []int{}
	queue := []int{m.Init}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for a := range m.Inputs {
			if t := m.Next[s][a]; !seen[t] {
				seen[t] = true
				access[t] = append(slices.Clone(access[s]), a)
				queue = append(queue, t)
			}
		}
	}
	var cover [][]int
	for s := range m.NumStates() {
		if !seen[s] {
			continue
		}
		for a := range m.Inputs {
			cover = append(cover, append(slices.Clone(access[s]), a))
		}
	}
	return cover
}

func coverSeeds() []Seed {
	m := accessModel()
	var out []Seed
	for _, w := range transitionCover(m) {
		// FuzzKeyorixHTTPAPISequence: 0xFF enables every operation; a step is
		// three bytes (op, who or principal, project or secret). A read as
		// who=3 uses mode 3, principal 0's own token. The second form adds 3
		// to each op byte (same operation, other first-byte probe gate).
		for _, shift := range []byte{0, 3} {
			prog := []byte{0xFF}
			for _, a := range w {
				p, op := byte(a/3), byte(a%3) // #nosec G115 -- a is a transition index over a handful of secrets and 3 ops
				who := byte(0)
				if op == opRead {
					who = 3
				}
				prog = append(prog, op+shift, who, p)
			}
			out = append(out, Seed{httpDir, "FuzzKeyorixHTTPAPISequence", "cover", []string{bytesArg(prog)}})
		}
		// FuzzConcurrentOpsLinearizable: two goroutines, GOMAXPROCS 2, then
		// four bytes per op (kind, principal, secret, yield); consecutive
		// ops go to alternating goroutines.
		prog := []byte{0, 0}
		for _, a := range w {
			prog = append(prog, byte(a%3), 0, byte(a/3), 0) // #nosec G115 -- a is a transition index over a handful of secrets and 3 ops
		}
		out = append(out, Seed{httpDir, "FuzzConcurrentOpsLinearizable", "cover", []string{bytesArg(prog)}})
	}
	return out
}
