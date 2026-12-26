package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every action `campaign decide` accepts must be confirmed in the past tense
// (issue #6091: "revoke" used to print "revokeed").
func TestRunAccessReviewCampaignDecide_ConfirmationPastTense(t *testing.T) {
	cases := []struct {
		action string
		want   string
	}{
		{"attest", "Item 3 attested in campaign 2.\n"},
		{"revoke", "Item 3 revoked in campaign 2.\n"},
	}
	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/projects/1/access-review/campaigns/2/items/3/decide" || r.Method != http.MethodPost {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, `{"data":{}}`)
			}))
			defer srv.Close()
			setAccessReviewCreds(t, srv)
			campaignProject, campaignID, campaignItem, campaignAction = 1, 2, 3, tc.action
			defer func() { campaignProject, campaignID, campaignItem, campaignAction = 0, 0, 0, "" }()

			out := captureStdout(t, func() {
				if err := accessReviewCampaignDecideCmd.RunE(accessReviewCampaignDecideCmd, nil); err != nil {
					t.Fatalf("campaign decide --action %s: %v", tc.action, err)
				}
			})
			if out != tc.want {
				t.Fatalf("output = %q, want %q", out, tc.want)
			}
		})
	}
}
