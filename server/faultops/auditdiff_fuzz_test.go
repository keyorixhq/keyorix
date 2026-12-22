package faultops

import "testing"

// auditDiffSeeds are the sequences the survey (auditdiff_survey_test.go) commits: one
// byte for the length, then (generator+principal, op index, project) triples.
var auditDiffSeeds = [][]byte{
	{0, 0, 0, 0},
	{1, 0, 3, 0, 0, 4, 0},
	{2, 1, 0, 0, 1, 2, 1, 0, 9, 0},
	{3, 0, 5, 0, 1, 1, 0, 0, 7, 1, 1, 3, 1},
}

// FuzzAuditStateDiff drives a sequence of API operations (opCatalog as admin, or a
// mixed-principal triple) over one world and applies the audit-vs-state rule to every
// request. Findings registered in adKnownHits are classified hits and do not fail.
func FuzzAuditStateDiff(f *testing.F) {
	for _, s := range auditDiffSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, unknown := adRunSequence(t, data)
		for _, u := range unknown {
			t.Errorf("%s", u)
		}
	})
}
