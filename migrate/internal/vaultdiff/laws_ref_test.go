package vaultdiff

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// refEval is the tiny reference evaluator of docs/fuzzing/policy-laws.md ("Semantics"). It is
// written from that text, not from eval.go: a pattern is compiled to a regular expression and the
// wildcard rules are ranked by a comparator chain, where Local walks segments and compares a
// struct. The two flags plant a defect for the red proofs; the zero value is the correct reading.
//
// It does NOT verify Vault: it is one more reading of the same documentation.
type refEval struct {
	allowBeatsDeny bool // planted: at equal path an allow stanza overrides a deny stanza
	lastWins       bool // planted: at equal path the last stanza replaces the earlier ones
}

type refRule struct {
	path string
	caps map[string]bool
	deny bool
}

var refRe sync.Map // pattern -> *regexp.Regexp

func refMatch(pattern, path string) bool {
	if strings.Contains(pattern, "{{") {
		return false
	}
	v, ok := refRe.Load(pattern)
	if !ok {
		segs := strings.Split(pattern, "/")
		for i, s := range segs {
			switch {
			case s == "+":
				segs[i] = `[^/]+`
			case i == len(segs)-1 && strings.HasSuffix(s, "*"):
				segs[i] = regexp.QuoteMeta(strings.TrimSuffix(s, "*")) + `.*`
			default:
				segs[i] = regexp.QuoteMeta(s)
			}
		}
		v = regexp.MustCompile(`^` + strings.Join(segs, "/") + `$`)
		refRe.Store(pattern, v)
	}
	return v.(*regexp.Regexp).MatchString(path)
}

func refIsExact(pattern string) bool {
	return !strings.HasSuffix(pattern, "*") && !slices.Contains(strings.Split(pattern, "/"), "+")
}

// refKey is the ranking key: first wildcard offset, exactness of the ending, plus count, length.
func refFirstWildcard(pattern string) int {
	off := 0
	for _, s := range strings.SplitSeq(pattern, "/") {
		if s == "+" {
			return off
		}
		off += len(s) + 1
	}
	if strings.HasSuffix(pattern, "*") {
		return len(pattern) - 1
	}
	return len(pattern)
}

func refPlus(pattern string) int {
	n := 0
	for _, s := range strings.SplitSeq(pattern, "/") {
		if s == "+" {
			n++
		}
	}
	return n
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// refBetter orders two wildcard patterns, best first (negative: a ranks above b).
func refBetter(a, b string) int {
	return cmp.Or(
		-cmp.Compare(refFirstWildcard(a), refFirstWildcard(b)),
		-cmp.Compare(b2i(!strings.HasSuffix(a, "*")), b2i(!strings.HasSuffix(b, "*"))),
		cmp.Compare(refPlus(a), refPlus(b)),
		-cmp.Compare(len(a), len(b)),
		-cmp.Compare(a, b),
	)
}

func (r refEval) rules(ps []Policy) []*refRule {
	by := map[string]*refRule{}
	var order []string
	allowSeen := map[string]bool{}
	for _, p := range ps {
		for _, s := range p.Stanzas {
			if strings.Contains(s.Path, "{{") {
				continue
			}
			x := by[s.Path]
			if x == nil {
				x = &refRule{path: s.Path, caps: map[string]bool{}}
				by[s.Path] = x
				order = append(order, s.Path)
			}
			isDeny := slices.Contains(s.Caps, "deny")
			switch {
			case r.lastWins:
				x.caps = map[string]bool{}
				x.deny = isDeny
				if !isDeny {
					for _, c := range s.Caps {
						x.caps[c] = true
					}
				}
			case r.allowBeatsDeny:
				if isDeny {
					continue
				}
				allowSeen[s.Path] = true
				for _, c := range s.Caps {
					x.caps[c] = true
				}
			default:
				if isDeny {
					x.deny = true
				}
				for _, c := range s.Caps {
					x.caps[c] = true
				}
			}
		}
	}
	var out []*refRule
	for _, p := range order {
		x := by[p]
		if r.allowBeatsDeny {
			x.deny = !allowSeen[p]
		}
		out = append(out, x)
	}
	return out
}

// selected is the rule that answers path, nil when none matches.
func (r refEval) selected(rules []*refRule, path string) *refRule {
	for _, x := range rules {
		if refIsExact(x.path) && x.path == path {
			return x
		}
	}
	var best *refRule
	for _, x := range rules {
		if refIsExact(x.path) || !refMatch(x.path, path) {
			continue
		}
		if best == nil || refBetter(x.path, best.path) < 0 {
			best = x
		}
	}
	return best
}

// SelectedPath is the path of the rule that answers q ("" when none).
func (r refEval) SelectedPath(ps []Policy, q string) string {
	if x := r.selected(r.rules(ps), q); x != nil {
		return x.path
	}
	return ""
}

// Capabilities implements Evaluator.
func (r refEval) Capabilities(ps []Policy, paths []string) (map[string][]string, error) {
	rules := r.rules(ps)
	out := map[string][]string{}
	for _, q := range paths {
		x := r.selected(rules, q)
		if x == nil || x.deny || len(x.caps) == 0 {
			out[q] = []string{"deny"}
			continue
		}
		var c []string
		for k := range x.caps {
			c = append(c, k)
		}
		slices.Sort(c)
		out[q] = c
	}
	return out, nil
}
