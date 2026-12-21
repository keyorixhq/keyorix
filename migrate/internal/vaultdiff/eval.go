package vaultdiff

import (
	"slices"
	"sort"
	"strings"
)

// Evaluator answers one question: what capabilities does a token holding exactly the policy set
// ps have on each path? The answer is the list Vault's sys/capabilities returns: a subset of
// read/create/update/delete/list/sudo/patch, or ["deny"] (also what Vault answers when no stanza
// matches). The result has an entry for every requested path.
type Evaluator interface {
	Capabilities(ps []Policy, paths []string) (map[string][]string, error)
}

// Local is the in-repo evaluator, written from the Vault documentation (ACL policy syntax,
// "Priority matching", capability merging). It exists to unit-test the harness and the
// differential without a server; it is NOT the oracle. Where it and a real server disagree, the
// server is right and the finding is about this file.
//
// Templated stanzas ({{identity...}}) never match: a token without an entity does not get them.
type Local struct{}

type rule struct {
	path string
	caps map[string]bool
}

// merge folds every stanza of ps into one rule per distinct path: capabilities are unioned, and a
// deny anywhere on that path makes the rule just deny.
func merge(ps []Policy) []rule {
	var order []string
	by := map[string]*rule{}
	for _, p := range ps {
		for _, s := range p.Stanzas {
			if strings.Contains(s.Path, "{{") {
				continue
			}
			r := by[s.Path]
			if r == nil {
				r = &rule{path: s.Path, caps: map[string]bool{}}
				by[s.Path] = r
				order = append(order, s.Path)
			}
			if r.caps["deny"] || slices.Contains(s.Caps, "deny") {
				r.caps = map[string]bool{"deny": true}
				continue
			}
			for _, c := range s.Caps {
				r.caps[c] = true
			}
		}
	}
	out := make([]rule, 0, len(order))
	for _, p := range order {
		out = append(out, *by[p])
	}
	return out
}

func isGlob(pattern string) bool { return strings.HasSuffix(pattern, "*") }

func plusCount(pattern string) int {
	n := 0
	for _, s := range strings.Split(pattern, "/") {
		if s == "+" {
			n++
		}
	}
	return n
}

func isExact(pattern string) bool { return !isGlob(pattern) && plusCount(pattern) == 0 }

// firstWildcard is the offset of the first "+" segment or the trailing "*" (len when none).
func firstWildcard(pattern string) int {
	pos := 0
	for _, s := range strings.Split(pattern, "/") {
		if s == "+" {
			return pos
		}
		pos += len(s) + 1
	}
	if isGlob(pattern) {
		return len(pattern) - 1
	}
	return len(pattern)
}

type prio struct {
	first   int
	exactIs bool // not ending in "*"
	plus    int
	length  int
	path    string
}

func priority(pattern string) prio {
	return prio{firstWildcard(pattern), !isGlob(pattern), plusCount(pattern), len(pattern), pattern}
}

// higher reports whether a outranks b: the first wildcard later wins; then a path not ending in
// "*"; then fewer "+" segments; then longer; then lexicographically larger.
func (a prio) higher(b prio) bool {
	switch {
	case a.first != b.first:
		return a.first > b.first
	case a.exactIs != b.exactIs:
		return a.exactIs
	case a.plus != b.plus:
		return a.plus < b.plus
	case a.length != b.length:
		return a.length > b.length
	}
	return a.path > b.path
}

// matchPattern reports whether the ACL path pattern matches path: literal segments equal, "+" is
// any one segment, a trailing "*" is a prefix match from there on (it may cross "/").
func matchPattern(pattern, path string) bool {
	if strings.Contains(pattern, "{{") {
		return false
	}
	segs := strings.Split(pattern, "/")
	parts := strings.SplitN(path, "/", len(segs))
	if len(parts) < len(segs) {
		return false
	}
	for i, s := range segs {
		last := i == len(segs)-1
		switch {
		case s == "+":
			if last && strings.Contains(parts[i], "/") {
				return false
			}
		case last && strings.HasSuffix(s, "*"):
			return strings.HasPrefix(parts[i], strings.TrimSuffix(s, "*"))
		case parts[i] != s:
			return false
		}
	}
	return true
}

// Capabilities implements Evaluator.
func (Local) Capabilities(ps []Policy, paths []string) (map[string][]string, error) {
	rules := merge(ps)
	out := make(map[string][]string, len(paths))
	for _, path := range paths {
		out[path] = selectCaps(rules, path)
	}
	return out, nil
}

func selectRule(rules []rule, path string) *rule {
	var best *rule
	for i := range rules {
		r := &rules[i]
		if isExact(r.path) {
			if r.path == path {
				return r
			}
			continue
		}
		if !matchPattern(r.path, path) {
			continue
		}
		if best == nil || priority(r.path).higher(priority(best.path)) {
			best = r
		}
	}
	return best
}

func sortedCaps(r *rule) []string {
	caps := make([]string, 0, len(r.caps))
	for c := range r.caps {
		caps = append(caps, c)
	}
	sort.Strings(caps)
	return caps
}

func selectCaps(rules []rule, path string) []string {
	best := selectRule(rules, path)
	if best == nil || best.caps["deny"] || len(best.caps) == 0 {
		return []string{"deny"}
	}
	return sortedCaps(best)
}

// Match is one merged ACL rule.
type Match struct {
	Path string
	Caps []string
}

// Matching returns the rule Local's ACL selects for path (nil: none) and every OTHER rule whose
// pattern also matches it (the ones the selected rule shadows). Used to explain a differential
// result, never to produce the oracle's answer.
func Matching(ps []Policy, path string) (selected *Match, shadowed []Match) {
	rules := merge(ps)
	sel := selectRule(rules, path)
	for i := range rules {
		r := &rules[i]
		if (isExact(r.path) && r.path != path) || (!isExact(r.path) && !matchPattern(r.path, path)) {
			continue
		}
		m := Match{Path: r.path, Caps: sortedCaps(r)}
		if r == sel {
			selected = &m
		} else {
			shadowed = append(shadowed, m)
		}
	}
	return selected, shadowed
}
