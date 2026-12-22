// Package probes holds the replay probes of the cross-architecture differential: stateless
// parsers, formatters and crypto helpers, each reduced to the observable result of one input.
package probes

import (
	"sort"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/archdiff"
)

// All returns every probe, sorted by target name.
func All() []archdiff.Probe {
	ps := append(ownProbes(), libProbes()...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Target < ps[j].Target })
	return ps
}
