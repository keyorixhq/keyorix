package auditverify

// MUTANT-FLOORS-DEC-1: the exact edges of seal.go's pure rules, which the
// differential tests (built with the real core code path) reach only at the
// ids their fixtures happen to use.

import "testing"

func TestSealShapeValid_Edges(t *testing.T) {
	gap := func(lastGood, resume uint64) SealGap {
		return SealGap{LastGoodID: lastGood, LastGoodHash: "a", ResumeID: resume, ResumeHash: "b"}
	}
	for _, tc := range []struct {
		name string
		seal Seal
		want bool
	}{
		{"neither gaps nor truncation", Seal{}, false},
		{"truncation only", Seal{Truncation: &SealTruncation{}}, true},
		{"one gap", Seal{Gaps: []SealGap{gap(3, 5)}}, true},
		{"resume right after the last good row", Seal{Gaps: []SealGap{gap(3, 4)}}, true},
		{"resume equal to the last good row", Seal{Gaps: []SealGap{gap(3, 3)}}, false},
		{"resume before the last good row", Seal{Gaps: []SealGap{gap(3, 2)}}, false},
		{"resume id zero", Seal{Gaps: []SealGap{gap(0, 0)}}, false},
		{"empty resume hash", Seal{Gaps: []SealGap{{LastGoodID: 1, ResumeID: 3}}}, false},
		{"second gap starts at the first one's resume row", Seal{Gaps: []SealGap{gap(3, 5), gap(5, 8)}}, true},
		{"second gap starts after the first one's resume row", Seal{Gaps: []SealGap{gap(3, 5), gap(6, 8)}}, true},
		{"second gap starts before the first one's resume row", Seal{Gaps: []SealGap{gap(3, 5), gap(4, 8)}}, false},
		{"second gap is first one repeated", Seal{Gaps: []SealGap{gap(3, 5), gap(3, 5)}}, false},
	} {
		if got := sealShapeValid(&tc.seal); got != tc.want {
			t.Errorf("%s: sealShapeValid = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSealAnchorCovers_Edges(t *testing.T) {
	gapSeal := &Seal{Gaps: []SealGap{{LastGoodID: 10, ResumeID: 20}}}
	truncSeal := &Seal{Truncation: &SealTruncation{SurvivingHeadID: 10, CertifiedHeadID: 20}}
	for _, tc := range []struct {
		name string
		seal *Seal
		head uint64
		want bool
	}{
		{"gap: head at the last good row", gapSeal, 10, false},
		{"gap: head just past the last good row", gapSeal, 11, true},
		{"gap: head before the last good row", gapSeal, 9, false},
		{"truncation: head at the surviving head", truncSeal, 10, false},
		{"truncation: head just past the surviving head", truncSeal, 11, true},
		{"truncation: head before the surviving head", truncSeal, 9, false},
		{"neither", &Seal{}, 1 << 40, false},
	} {
		if got := sealAnchorCovers(tc.seal, tc.head); got != tc.want {
			t.Errorf("%s: sealAnchorCovers = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSealsCover_Edges(t *testing.T) {
	recs := []*Seal{
		{Gaps: []SealGap{{LastGoodID: 100, ResumeID: 110}}},
		{Gaps: []SealGap{{LastGoodID: 10, ResumeID: 20}}},
		{Truncation: &SealTruncation{SurvivingHeadID: 50, CertifiedHeadID: 60}},
	}
	for _, tc := range []struct {
		id   uint64
		k    int
		want bool
	}{
		{10, 1, false}, {11, 1, true}, {19, 1, true}, {20, 1, false},
		{50, 1, false}, {51, 1, true}, {60, 1, true}, {61, 1, false},
		{105, 1, false}, // the first record's gap is before k
		{105, 0, true},
		{11, 2, false}, {51, 2, true},
		{55, 3, false}, // no records after k
	} {
		if got := sealsCover(recs, tc.k, tc.id); got != tc.want {
			t.Errorf("sealsCover(k=%d, id=%d) = %v, want %v", tc.k, tc.id, got, tc.want)
		}
	}
}

func TestSummarizeSeals_TruncatedFlag(t *testing.T) {
	recs := []*Seal{
		{Seq: 1, Gaps: []SealGap{{LastGoodID: 1, ResumeID: 3}}},
		{Seq: 2, Truncation: &SealTruncation{SurvivingHeadID: 3}},
	}
	got := summarizeSeals(recs, Options{}, &Result{})
	if len(got) != 2 || got[0].Truncated || !got[1].Truncated {
		t.Fatalf("Truncated flags = %+v, want [false true]", got)
	}
}

// A seal whose rows a sanctioned purge removed needs no in-chain event only while the
// purge boundary is past the row after the seal's own head.
func TestCheckSealEvents_SanctionedPurgeBoundary(t *testing.T) {
	seal := &Seal{Seq: 1, payload: []byte("p"), After: SealCount{HeadID: 10}}
	for _, tc := range []struct {
		name      string
		rowID     uint64
		sanctione bool
		broken    bool
	}{
		{"purge boundary far past the seal head", 12, true, false},
		{"purge boundary two past the seal head", 13, true, false},
		{"purge boundary right after the seal head", 11, true, true},
		{"purge boundary at the seal head", 10, true, true},
		{"no sanctioned purge", 50, false, true},
	} {
		res := &Result{Verdict: VerdictValid}
		res.RetentionGap = RetentionGapStatus{Present: true, RowID: tc.rowID, Authenticated: tc.sanctione, Sanctioned: tc.sanctione}
		checkSealEvents(res, &loadedSeals{recs: []*Seal{seal}, authenticated: true})
		if got := res.Verdict == VerdictBroken; got != tc.broken {
			t.Errorf("%s: broken = %v, want %v (verdict %q)", tc.name, got, tc.broken, res.Verdict)
		}
	}
}
