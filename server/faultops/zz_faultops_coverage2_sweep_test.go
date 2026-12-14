package faultops

import (
	"fmt"
	"slices"
	"testing"
)

// faultopsCoverage2SweepOps are the ops FAULTOPS-COVERAGE-2 (#5335) moved from
// StatusPending to StatusFuzzed. Each ops_<area>_test.go appends its keys from init().
var faultopsCoverage2SweepOps []string

// faultopsCoverage2SweepExpected pins how many inputs the sweep probes per op (call
// 1..min(count, 5) x 3 fault kinds over the storage methods Execute calls) and how
// many of them fire. A sweep that quietly probes fewer inputs (a reset that changes
// what Execute calls, a skipped method) fails here instead of passing on less
// coverage. When an op legitimately changes its storage calls, update the number in
// the same commit and say why.
var faultopsCoverage2SweepExpected = map[string]int{
	grpcAuditCheckpointKey:  57,
	restAuditCheckpointKey:  51,
	restAnomalyAckKey:       30,
	restResendSetupLinkKey:  51,
	restSelfShareRemovalKey: 27,
	restBreakGlassReviewKey: 24,
	restInvitationResendKey: 39,
	restSSOLoginBeginKey:    9,
	restSAMLLoginBeginKey:   9,

	restWebAuthnDeleteCredentialKey: 60,
	restWebAuthnReauthBeginKey:      21,
	restWebAuthnReauthFinishKey:     36,
	restWebAuthnRegisterBeginKey:    21,
	restWebAuthnLoginBeginKey:       18,
	restWebAuthnPasswordlessBegin:   9,
	restWebAuthnPasswordlessFinish:  45,
}

// faultopsCoverage2SweepSkipMethods names storage methods the sweep does not probe for an
// op, because the call is made from a detached goroutine after the response
// (goSafe -> RecordLogin -> UpdateLastLogin) and so lands before or after the armed
// fault's ordinal depending on scheduling: the probe counted it and the faulted run did not
// reach it in about one run in ten (47 of 48 fired). The call is best-effort bookkeeping
// that the login's response does not wait for; the state it writes (last_login_at) is
// compared by every other iteration after drainAllBackgroundGoroutines.
var faultopsCoverage2SweepSkipMethods = map[string]map[string]bool{
	restWebAuthnPasswordlessFinish: {"UpdateLastLogin": true},
}

// TestFaultopsCoverage2Sweep is TestSCIMOpsFaultSweep for faultopsCoverage2SweepOps:
// each op runs once unfaulted to learn which storage methods Execute calls and how
// often, then every (method, call 1..5, fault kind) is injected through the fuzzer's
// own iteration body, so every oracle (state diff against the audit rows, ambiguous
// commit, owed audit, effect-then-error) judges each write point.
func TestFaultopsCoverage2Sweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exhaustive sweep; run without -short")
	}
	if len(faultopsCoverage2SweepOps) == 0 {
		t.Fatal("no op registered for the sweep")
	}
	ref := buildReusableFaultWorld(t, nil)
	ref.keepEncryptionAcrossResets(t)
	w := buildReusableFaultWorld(t, nil)
	w.keepEncryptionAcrossResets(t)
	methods := storageInterfaceMethodNames()
	keys := slices.Clone(faultopsCoverage2SweepOps)
	slices.Sort(keys)
	for _, key := range keys {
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
			if faultopsCoverage2SweepSkipMethods[key][name] {
				continue
			}
			n := min(counts[name], 5)
			for nth := 1; nth <= n; nth++ {
				for kind := range 3 {
					total++
					data := []byte{byte(opIdx), byte(mi >> 8), byte(mi), byte(nth - 1), byte(kind)}
					t.Run(fmt.Sprintf("%s/%x", key, data), func(t *testing.T) {
						before := fired
						runOneFuzzIterationWithWorlds(t, data, ref, w, func(oracleInput) { fired++ })
						if fired == before {
							t.Logf("UNFIRED %s method=%s nth=%d kind=%d", key, name, nth, kind)
						}
					})
				}
			}
		}
		if fired == 0 {
			t.Fatalf("op %q: none of the %d probed inputs fired a fault, the sweep checks nothing", key, total)
		}
		if want, ok := faultopsCoverage2SweepExpected[key]; !ok || total != want || fired != want {
			t.Errorf("op %q: probed %d inputs and %d fired, pinned %d (every probed input must fire; see faultopsCoverage2SweepExpected)", key, total, fired, want)
		}
		t.Logf("SWEEP %s: %d of %d probed inputs fired a fault and were checked by the oracles", key, fired, total)
	}
}
