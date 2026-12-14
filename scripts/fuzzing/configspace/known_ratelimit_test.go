package configspace

import (
	"strings"
	"testing"
)

// TestKnownRowsMatchRateLimitLoad: Load refuses a written non-positive
// requests_per_second or burst on an enabled limiter (TestLoad_RateLimitNonPositiveNumbersFail
// in internal/config), so no known.tsv row may describe such a value as accepted,
// started or unwarned. Unlike TestKnownFindingsReproduce this needs no campaign
// template, so it runs in plain go test.
func TestKnownRowsMatchRateLimitLoad(t *testing.T) {
	known, err := ParseKnown(mustModel(t), knownTSV)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range known {
		kind, param, _ := strings.Cut(k.Key, ":")
		rlParam := strings.HasPrefix(param, "http.rl.") || strings.HasPrefix(param, "grpc.rl.")
		accepted := kind == "invalid-accepted" || kind == "proc-invalid-started"
		if (accepted && rlParam) || k.Key == "no-warning:P06" {
			t.Errorf("%s (%s): describes lenient rate-limit handling that Load now refuses; remove the row", k.ID, k.Key)
		}
	}
}
