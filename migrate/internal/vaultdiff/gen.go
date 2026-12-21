// Package vaultdiff is the harness for the Vault policy differential (VAULTDIFF-1,
// docs/fuzzing/vault-diff.md): a structured generator of Vault ACL policy sets and probe paths,
// an Evaluator interface, and two evaluators (a real Vault/OpenBao server, and a small in-repo
// one written from the Vault documentation that only tests the harness itself).
//
// It is stdlib-only and knows nothing about accessplan: the differential lives in
// accessplan's test files, where the unexported types are.
//
// The generator is byte-driven (so a Go fuzzer can mutate it) but structured: every stanza is a
// fixed-width record over a small vocabulary, so overlapping stanzas, boundary probes and
// hand-written seeds are all reachable and a mutated input is still a valid policy set.
package vaultdiff

import (
	"slices"
	"strings"
)

// Vocabulary. Small on purpose: a handful of names makes overlapping and shadowing stanzas the
// common case rather than a coincidence. "other" is not a Keyorix project and "stage" is not a
// Keyorix environment in the accessplan fixture, so unroutable paths occur too.
var (
	Mounts   = []string{"secret/data", "kv1", "secret/metadata"}
	Projects = []string{"team-a", "team-b", "other"}
	Envs     = []string{"dev", "prod", "stage"}
	Names    = []string{"db", "api", "db2"}
)

// Capabilities a stanza may list. Index order is the bit order of Rec.Caps.
var Capabilities = []string{"read", "create", "update", "delete", "list", "sudo", "deny", "patch"}

// Shape is the path form of a stanza.
type Shape byte

const (
	ShapeExact         Shape = iota // m/p/e/n
	ShapeEnvGlob                    // m/p/e/*
	ShapeProjectGlob                // m/p/*
	ShapeMountGlob                  // m/*
	ShapePartialGlob                // m/p/e/n*   (prefix inside the last segment)
	ShapePlusEnvGlob                // m/p/+/*
	ShapePlusProject                // m/+/e/*
	ShapePlusName                   // m/p/+/n
	ShapePlusPlus                   // m/+/+/*
	ShapeTemplated                  // m/p/{{identity.entity.name}}/*
	ShapeTemplatedDeep              // m/{{identity.entity.name}}/e/n
	numShapes
)

// Rec is one stanza as indices into the vocabulary: the fixed-width unit of the byte encoding.
type Rec struct {
	NewPolicy bool  // start a new policy before this stanza
	Shape     Shape // path form
	Mount     byte  // index into Mounts
	Project   byte  // index into Projects
	Env       byte  // index into Envs
	Name      byte  // index into Names
	Caps      byte  // bitmask over Capabilities
}

// RecSize is the encoded width of a Rec.
const RecSize = 7

// MaxRecs bounds a generated set, so one input is one small policy set.
const MaxRecs = 8

// Encode is the byte form of recs (the inverse of Decode for every in-range Rec).
func Encode(recs []Rec) []byte {
	var out []byte
	for _, r := range recs {
		var np byte
		if r.NewPolicy {
			np = 1
		}
		out = append(out, np, byte(r.Shape), r.Mount, r.Project, r.Env, r.Name, r.Caps)
	}
	return out
}

// Decode reads up to MaxRecs records; a trailing partial record is ignored and every index is
// reduced into range, so every input decodes to a valid (possibly empty) set.
func Decode(b []byte) []Rec {
	var recs []Rec
	for len(b) >= RecSize && len(recs) < MaxRecs {
		recs = append(recs, Rec{
			NewPolicy: b[0]&1 == 1,
			Shape:     Shape(b[1] % byte(numShapes)),
			Mount:     b[2] % byte(len(Mounts)),   // #nosec G115 -- len of a small fixed table, well under 256
			Project:   b[3] % byte(len(Projects)), // #nosec G115 -- len of a small fixed table, well under 256
			Env:       b[4] % byte(len(Envs)),     // #nosec G115 -- len of a small fixed table, well under 256
			Name:      b[5] % byte(len(Names)),    // #nosec G115 -- len of a small fixed table, well under 256
			Caps:      b[6],
		})
		b = b[RecSize:]
	}
	return recs
}

// Stanza is one `path "..." { capabilities = [...] }` block.
type Stanza struct {
	Path string
	Caps []string
}

// Policy is a named ACL policy.
type Policy struct {
	Name    string
	Stanzas []Stanza
}

// HCL renders the policy as Vault ACL HCL.
func (p Policy) HCL() string {
	var sb strings.Builder
	for _, s := range p.Stanzas {
		sb.WriteString("path \"" + s.Path + "\" {\n  capabilities = [")
		for i, c := range s.Caps {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString("\"" + c + "\"")
		}
		sb.WriteString("]\n}\n")
	}
	return sb.String()
}

const templateSeg = "{{identity.entity.name}}"

// Path renders the stanza path of r.
func (r Rec) Path() string {
	m, p, e, n := Mounts[int(r.Mount)%len(Mounts)], Projects[int(r.Project)%len(Projects)], Envs[int(r.Env)%len(Envs)], Names[int(r.Name)%len(Names)]
	switch r.Shape % numShapes {
	case ShapeExact:
		return m + "/" + p + "/" + e + "/" + n
	case ShapeEnvGlob:
		return m + "/" + p + "/" + e + "/*"
	case ShapeProjectGlob:
		return m + "/" + p + "/*"
	case ShapeMountGlob:
		return m + "/*"
	case ShapePartialGlob:
		return m + "/" + p + "/" + e + "/" + n[:1] + "*"
	case ShapePlusEnvGlob:
		return m + "/" + p + "/+/*"
	case ShapePlusProject:
		return m + "/+/" + e + "/*"
	case ShapePlusName:
		return m + "/" + p + "/+/" + n
	case ShapePlusPlus:
		return m + "/+/+/*"
	case ShapeTemplated:
		return m + "/" + p + "/" + templateSeg + "/*"
	default:
		return m + "/" + templateSeg + "/" + e + "/" + n
	}
}

// CapList is the capability names r.Caps selects, in Capabilities order. An empty mask selects
// "read" so every stanza grants or denies something.
func (r Rec) CapList() []string {
	var out []string
	for i, c := range Capabilities {
		if r.Caps&(1<<uint(i)) != 0 {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		out = []string{"read"}
	}
	return out
}

// Policies groups recs into named policies (p0, p1, ...). A set always has at least one policy
// when recs is non-empty; the first record always opens it.
func Policies(recs []Rec) []Policy {
	var out []Policy
	for i, r := range recs {
		if i == 0 || r.NewPolicy {
			out = append(out, Policy{Name: "p" + string(rune('0'+len(out)))}) // #nosec G115 -- len(out) <= MaxRecs (8), so the rune is a digit
		}
		cur := &out[len(out)-1]
		cur.Stanzas = append(cur.Stanzas, Stanza{Path: r.Path(), Caps: r.CapList()})
	}
	return out
}

// GenPolicies is Policies(Decode(b)).
func GenPolicies(b []byte) []Policy { return Policies(Decode(b)) }

// Queries returns probe paths near the boundaries of the stanzas of ps: for each stanza path its
// literal head (up to the first wildcard or template) is probed exactly, one level below, with a
// sibling name, with the prefix cut inside the last segment, one level above, and with each `+`
// segment filled by two different names. Deterministic, deduplicated, sorted, templates never
// probed literally, and never more than MaxQueries.
func Queries(ps []Policy) []string {
	set := map[string]bool{}
	add := func(p string) {
		if p != "" && !strings.Contains(p, "{{") && !strings.HasSuffix(p, "*") {
			set[p] = true
		}
	}
	for _, p := range ps {
		for _, s := range p.Stanzas {
			segs := strings.Split(strings.TrimSuffix(s.Path, "*"), "/")
			if strings.HasSuffix(s.Path, "*") && segs[len(segs)-1] == "" {
				segs = segs[:len(segs)-1] // "m/p/e/*" -> head "m/p/e"
			}
			fill := func(with string) []string {
				out := make([]string, len(segs))
				for i, sg := range segs {
					out[i] = sg
					if sg == "+" {
						out[i] = with
					}
					if strings.Contains(sg, "{{") {
						out[i] = with
					}
				}
				return out
			}
			for _, with := range []string{Envs[0], Envs[1], Names[0], "zz"} {
				f := fill(with)
				head := strings.Join(f, "/")
				add(head)                  // the boundary itself
				add(head + "/x")           // one level below
				add(head + "/x/y")         // two levels below
				add(head + "x")            // continues inside the last segment
				add(head + "/" + Names[0]) // a name directly below
				if len(f) > 1 {
					add(strings.Join(f[:len(f)-1], "/") + "/" + Names[2]) // sibling of the last segment
					add(strings.Join(f[:len(f)-1], "/"))                  // one level above
				}
				if last := f[len(f)-1]; len(last) > 1 {
					add(strings.Join(f[:len(f)-1], "/") + "/" + last[:1]) // cut inside the last segment
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	slices.Sort(out)
	if len(out) > MaxQueries {
		// An even stride, not a prefix cut: the sorted order groups by mount, and a cut would
		// drop every probe of the last mount.
		kept := make([]string, 0, MaxQueries)
		for i := range MaxQueries {
			kept = append(kept, out[i*len(out)/MaxQueries])
		}
		out = kept
	}
	return out
}

// MaxQueries bounds the probes per policy set (each is one request against a real server).
const MaxQueries = 120
