package http

import "testing"

// TestOSIdempotentReadSkip_ScopedToTheWritingExport pins the idempotent-read oracle's
// exemption for the audit CSV export to that one operation. Both CSV exports share the
// "export.csv" collection key, so a collection-keyed exemption would also switch the oracle
// off for exportAccessReviewCampaignCSV, a pure deterministic read. Every osVolatileReadOps
// key must name an operation in the spec, so a renamed operationId cannot leave a dead entry.
func TestOSIdempotentReadSkip_ScopedToTheWritingExport(t *testing.T) {
	osLoadSpec(t)
	byID := map[string]osOp{}
	for _, o := range osEnumerate(osSpec) {
		byID[o.opID] = o
	}
	for id := range osVolatileReadOps {
		if _, ok := byID[id]; !ok {
			t.Errorf("osVolatileReadOps names %q, which is not an operation in the spec", id)
		}
	}
	audit, ok := byID["exportAuditLogsCSV"]
	if !ok {
		t.Fatal("exportAuditLogsCSV not found in the spec")
	}
	campaign, ok := byID["exportAccessReviewCampaignCSV"]
	if !ok {
		t.Fatal("exportAccessReviewCampaignCSV not found in the spec")
	}
	if audit.collection != campaign.collection {
		t.Logf("premise changed: collections now differ (%q vs %q)", audit.collection, campaign.collection)
	}
	if !osIdempotentReadSkipped(&audit) {
		t.Error("exportAuditLogsCSV must be skipped: it writes its own audit.exported row")
	}
	if osIdempotentReadSkipped(&campaign) {
		t.Errorf("exportAccessReviewCampaignCSV (collection %q) must stay under the idempotent-read oracle", campaign.collection)
	}
}
