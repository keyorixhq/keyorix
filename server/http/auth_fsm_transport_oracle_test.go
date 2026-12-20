package http

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
)

// TestAuthFSM_TransportOracleChecksEveryPosition: an allowlisted difference
// at one position must not hide a later one in the same word (the oracle once
// stopped at the first differing position). Two fake doors answer the
// allowlisted forced-reset pair at position 1 and, in the first case, a REST
// s=unauth against a gRPC s=allow at position 2, which no row accepts.
func TestAuthFSM_TransportOracleChecksEveryPosition(t *testing.T) {
	inputs := []string{symLoginOK, symForcedReset, symRefresh}
	const (
		loginOut = "2xx/s=allow,p=-"
		resetRef = "2xx/s=unauth,p=unauth"
		resetGrp = "2xx/s=forbidden,p=forbidden"
	)
	allow := map[string]fsmAllowRow{}
	row := fsmAllowRow{pair: "rest-grpc", input: symForcedReset, reference: resetRef, other: resetGrp, class: "known-open", citation: "test"}
	allow[row.key()] = row
	door := func(resetOut, refreshOut string) mealy.SUL {
		return mealy.SULFunc(func(w []int) ([]string, error) {
			outs := make([]string, len(w))
			for i, x := range w {
				switch inputs[x] {
				case symLoginOK:
					outs[i] = loginOut
				case symForcedReset:
					outs[i] = resetOut
				default:
					outs[i] = refreshOut
				}
			}
			return outs, nil
		})
	}
	word := []int{0, 1, 2}

	hidden := judgeWord(allow, "rest-grpc", inputs, door(resetRef, "2xx/s=unauth,p=-"), door(resetGrp, "2xx/s=allow,p=-"), word)
	if len(hidden) != 2 || !hidden[0].allowed || hidden[1].allowed || hidden[1].pos != 2 {
		t.Fatalf("want the allowlisted forced-reset at 1 and the unallowed refresh at 2, got %+v", hidden)
	}

	agree := judgeWord(allow, "rest-grpc", inputs, door(resetRef, "2xx/s=allow,p=-"), door(resetGrp, "2xx/s=allow,p=-"), word)
	if len(agree) != 1 || !agree[0].allowed {
		t.Fatalf("want only the allowlisted forced-reset difference, got %+v", agree)
	}
}
