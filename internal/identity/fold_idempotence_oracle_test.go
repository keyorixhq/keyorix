package identity

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/roundtrip"
)

func TestFoldIdempotentAndAgrees(t *testing.T) {
	fns := map[string]func(string) string{
		"FoldForSearch":   FoldForSearch,
		"FoldProjectName": FoldProjectName,
		"NewFoldedName": func(s string) string {
			n, err := NewFoldedName(s)
			if err != nil {
				return s
			}
			return n.Folded()
		},
		"NewAddressName": func(s string) string {
			n, err := NewAddressName(s)
			if err != nil {
				return s
			}
			return n.String()
		},
	}
	all := append([]string{}, roundtrip.Seeds...)
	for _, s := range roundtrip.Seeds {
		all = append(all, roundtrip.Variants(s)...)
	}
	for name, f := range fns {
		for _, s := range all {
			if err := roundtrip.IdempotentString(name, f, s); err != nil {
				t.Error(err)
			}
		}
	}
	// agreement: FoldProjectName vs NewFoldedName where valid
	for _, a := range roundtrip.Seeds {
		for _, b := range roundtrip.Variants(a) {
			na, e1 := NewFoldedName(a)
			nb, e2 := NewFoldedName(b)
			if e1 != nil || e2 != nil {
				continue
			}
			err := roundtrip.EquivalenceAgrees(a, b,
				roundtrip.KeyRelation("FoldProjectName", FoldProjectName),
				roundtrip.Relation{Name: "NewFoldedName", Same: func(_, _ string) bool { return na.Folded() == nb.Folded() }})
			if err != nil {
				t.Error(err)
			}
		}
	}
}
