package faultops

import (
	"fmt"
	"slices"
	"testing"
)

// tailsDec2SweepOps are the ops TEST-TAILS-DEC-2 item 2 (#5335) moved from
// StatusPending to StatusFuzzed, plus the four connect ref-grant ops main registers in
// ops_connect_ref_grants_test.go (same issue). Like scimSweepOps they are swept on every default
// run: each op is run once unfaulted, then every storage method it called is faulted
// (call 1..min(count, 5) x every kind) through the fuzzer's own iteration body, so
// the oracles check "an error response leaves no partial commit, a success changed
// state, every committed change has its audit row" for each fault.
var tailsDec2SweepOps = []string{
	"REST POST /api/v1/connect/ref-grants",
	"REST DELETE /api/v1/connect/ref-grants/{id}",
	"GRPC keyorix.v1.ConnectService.CreateRefGrant",
	"GRPC keyorix.v1.ConnectService.DeleteRefGrant",
	"REST POST /api/v1/audit/anomalies/{id}/acknowledge",
	"REST POST /api/v1/projects/{id}/break-glass/{activationId}/review",
	"REST DELETE /api/v1/secrets/{id}/self-share",
	"REST POST /api/v1/users/{id}/resend-setup-link",
	"REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend",
}

// tailsDec2SweepExpectedInputs pins how many inputs the sweep probes per op and how
// many of them fire (see scimSweepExpectedInputs): a sweep that quietly probes less
// fails here instead of passing on less coverage. Update a number in the same commit
// as the storage calls it counts, and say why.
var tailsDec2SweepExpectedInputs = map[string]int{
	"REST POST /api/v1/connect/ref-grants":                              15,
	"REST DELETE /api/v1/connect/ref-grants/{id}":                       36,
	"GRPC keyorix.v1.ConnectService.CreateRefGrant":                     30,
	"GRPC keyorix.v1.ConnectService.DeleteRefGrant":                     51,
	"REST POST /api/v1/audit/anomalies/{id}/acknowledge":                30,
	"REST POST /api/v1/projects/{id}/break-glass/{activationId}/review": 24,
	"REST DELETE /api/v1/secrets/{id}/self-share":                       27,
	"REST POST /api/v1/users/{id}/resend-setup-link":                    51,
	"REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend": 48,
}

func TestTailsDec2OpsFaultSweep(t *testing.T) {
	methods := storageInterfaceMethodNames()
	if len(tailsDec2SweepExpectedInputs) != len(tailsDec2SweepOps) {
		t.Fatalf("tailsDec2SweepExpectedInputs pins %d ops, tailsDec2SweepOps lists %d", len(tailsDec2SweepExpectedInputs), len(tailsDec2SweepOps))
	}
	ref := buildReusableFaultWorld(t, nil)
	w := buildReusableFaultWorld(t, nil)
	for _, key := range tailsDec2SweepOps {
		opIdx := slices.IndexFunc(opCatalog, func(o operation) bool { return o.Key == key })
		if opIdx < 0 || opIdx > 255 {
			t.Fatalf("op %q not addressable by one fuzz byte (index %d)", key, opIdx)
		}
		counts := probeExecuteCalls(t, w, opCatalog[opIdx])
		if len(counts) == 0 {
			t.Fatalf("op %q: the unfaulted run called no storage method", key)
		}
		fired, total := 0, 0
		for mi, name := range methods {
			n := min(counts[name], 5)
			for nth := 1; nth <= n; nth++ {
				for kind := range 3 {
					total++
					data := []byte{byte(opIdx), byte(mi >> 8), byte(mi), byte(nth - 1), byte(kind)}
					t.Run(fmt.Sprintf("%s/%x", key, data), func(t *testing.T) {
						runOneFuzzIterationWithWorlds(t, data, ref, w, func(oracleInput) { fired++ })
					})
				}
			}
		}
		if fired == 0 {
			t.Fatalf("op %q: none of the %d probed inputs fired a fault, the sweep checks nothing", key, total)
		}
		if want, ok := tailsDec2SweepExpectedInputs[key]; !ok || total != want || fired != want {
			t.Errorf("op %q: probed %d inputs and %d fired, pinned %d (every probed input must fire; see tailsDec2SweepExpectedInputs)", key, total, fired, want)
		}
		t.Logf("SWEEP %s: %d of %d probed inputs fired a fault and were checked by the oracles", key, fired, total)
	}
}
